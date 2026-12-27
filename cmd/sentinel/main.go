package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/sentinel-ai/sentinel/internal/agent"
	"github.com/sentinel-ai/sentinel/internal/integrations"
	"github.com/sentinel-ai/sentinel/internal/licensing"
	"github.com/sentinel-ai/sentinel/internal/mcpserver"
	"github.com/sentinel-ai/sentinel/internal/ollama"
	"github.com/sentinel-ai/sentinel/internal/plans"
	"github.com/sentinel-ai/sentinel/internal/protocol"
	"github.com/sentinel-ai/sentinel/internal/runtime"
	"github.com/sentinel-ai/sentinel/internal/security"
	"github.com/sentinel-ai/sentinel/internal/storage"
)

const (
	defaultAuditLogPath = ".sentinel/audit.jsonl"
	defaultMemoryDBPath = ".sentinel/memory.db"
	defaultLicensePath  = ".sentinel/license.key"
	defaultPlansDir     = "plans"
)

type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error {
	for _, part := range strings.Split(v, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			*s = append(*s, part)
		}
	}
	return nil
}

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	switch os.Args[1] {
	case "demo":
		if err := runDemo(); err != nil {
			fmt.Fprintf(os.Stderr, "demo error: %v\n", err)
			os.Exit(1)
		}
	case "doctor":
		if err := runDoctor(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "doctor error: %v\n", err)
			os.Exit(1)
		}
	case "audit":
		if err := runAudit(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "audit error: %v\n", err)
			os.Exit(1)
		}
	case "memory":
		if err := runMemory(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "memory error: %v\n", err)
			os.Exit(1)
		}
	case "worker":
		if err := runWorker(); err != nil {
			fmt.Fprintf(os.Stderr, "worker error: %v\n", err)
			os.Exit(1)
		}
	case "eval":
		if err := runEvalOrExec(false, os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "eval error: %v\n", err)
			os.Exit(1)
		}
	case "exec":
		if err := runEvalOrExec(true, os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "exec error: %v\n", err)
			os.Exit(1)
		}
	case "kali":
		if err := runKali(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "kali error: %v\n", err)
			os.Exit(1)
		}
	case "ask":
		if err := runAsk(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "ask error: %v\n", err)
			os.Exit(1)
		}
	case "license":
		if err := runLicense(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "license error: %v\n", err)
			os.Exit(1)
		}
	case "plan":
		if err := runPlanCLI(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "plan error: %v\n", err)
			os.Exit(1)
		}
	case "debt-radar":
		if err := runDebtRadar(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "debt-radar error: %v\n", err)
			os.Exit(1)
		}
	case "mcp":
		if err := runMCP(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "mcp error: %v\n", err)
			os.Exit(1)
		}
	case "roles":
		runRoles()
	default:
		printUsage()
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Println("Sentinel-IA — Offensive Security AI Workbench (Phases 1–4)")
	fmt.Println("Usage:")
	fmt.Println("  sentinel demo                                     Run Phase 1–4 worker, Conclave, routing & memory demo")
	fmt.Println("  sentinel doctor [--json]                          Check sentinel-policy, Seatbelt, Docker, Ollama & SQLite")
	fmt.Println("  sentinel audit [--limit 50] [--audit-log <p>]     Dump newest-first audit log entries as JSON")
	fmt.Println("  sentinel memory <add|search|list> [flags]         Manage semantic vector memory (.sentinel/memory.db)")
	fmt.Println("  sentinel eval [flags] -- <cmd> [args...]          Evaluate command via Conclave + Rust Policy Engine")
	fmt.Println("  sentinel exec [flags] -- <cmd> [args...]          Evaluate & execute inside macOS Seatbelt (fail-closed)")
	fmt.Println("  sentinel kali up [--project <dir>] [--internal]   Launch isolated Kali container on sentinel-net")
	fmt.Println("  sentinel kali exec [flags] -- <cmd> [args...]     Conclave-gated execution inside Kali container")
	fmt.Println("  sentinel kali down [--id <id>] [--name <name>]    Destroy ephemeral Kali container")
	fmt.Println("  sentinel ask --model <m> --prompt \"<text>\"        Ask Ollama for an ActionIntent & audit via Conclave")
	fmt.Println("  sentinel license status [flags]                   Verify offline Ed25519 Enterprise license status")
	fmt.Println("  sentinel plan <list|run> [flags]                  List or run audited Conclave Plan templates")
	fmt.Println("  sentinel debt-radar [--path .] [--json]           Zero-telemetry Debt-Radar scan (CLI, loopback HTTP, or offline)")
	fmt.Println("  sentinel mcp [--db <p>] [--audit-log <p>]         Run local zero-telemetry MCP server over stdio")
	fmt.Println("  sentinel worker                                   Internal JSON worker loop (stdin/stdout)")
	fmt.Println("  sentinel roles                                    Show 5-agent hierarchy")
}

type doctorComponent struct {
	Available bool   `json:"available"`
	Detail    string `json:"detail"`
}

type doctorReport struct {
	Edition        string          `json:"edition"`
	SentinelPolicy doctorComponent `json:"sentinel_policy"`
	MacOSSeatbelt  doctorComponent `json:"macos_seatbelt"`
	DockerKali     doctorComponent `json:"docker_kali"`
	Ollama         struct {
		Available bool     `json:"available"`
		BaseURL   string   `json:"base_url"`
		Models    []string `json:"models,omitempty"`
		Detail    string   `json:"detail"`
	} `json:"ollama"`
	VectorMemory struct {
		Available bool   `json:"available"`
		Path      string `json:"path"`
		Count     int    `json:"count"`
		Detail    string `json:"detail"`
	} `json:"vector_memory"`
}

func runDoctor(args []string) error {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "output structured JSON")
	dbPath := fs.String("db", defaultMemoryDBPath, "SQLite vector memory path")
	if err := fs.Parse(args); err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var rep doctorReport
	lic := resolveLicenseStatus(defaultLicensePath, os.Getenv("SENTINEL_LICENSE_PUBKEY"))
	rep.Edition = string(lic.Edition)

	if bin, err := security.LocatePolicyBinary(); err == nil {
		rep.SentinelPolicy = doctorComponent{Available: true, Detail: bin}
	} else {
		rep.SentinelPolicy = doctorComponent{Available: false, Detail: err.Error()}
	}

	macRT := integrations.NewNativeMacOSRuntime().Status(ctx)
	rep.MacOSSeatbelt = doctorComponent{Available: macRT.Available, Detail: macRT.Description}

	kaliRT := integrations.NewDockerKaliRuntime().Status(ctx)
	rep.DockerKali = doctorComponent{Available: kaliRT.Available, Detail: kaliRT.Description}

	llm := ollama.NewClient("")
	rep.Ollama.BaseURL = llm.BaseURL
	models, err := llm.HealthCheck(ctx)
	if err != nil {
		rep.Ollama.Available = false
		rep.Ollama.Detail = err.Error()
	} else {
		rep.Ollama.Available = true
		rep.Ollama.Models = models
		rep.Ollama.Detail = fmt.Sprintf("%d model(s) loaded", len(models))
	}

	rep.VectorMemory.Path = *dbPath
	if vs, err := storage.NewVectorStore(*dbPath); err == nil {
		count, cerr := vs.Count()
		_ = vs.Close()
		if cerr == nil {
			rep.VectorMemory.Available = true
			rep.VectorMemory.Count = count
			rep.VectorMemory.Detail = fmt.Sprintf("SQLite vector store ready (%d memories)", count)
		} else {
			rep.VectorMemory.Detail = cerr.Error()
		}
	} else {
		rep.VectorMemory.Detail = err.Error()
	}

	if *asJSON {
		out, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Println(string(out))
		return nil
	}

	fmt.Println("=== Sentinel-IA Doctor ===")
	fmt.Printf("[INFO] edition: %s\n", rep.Edition)
	fmt.Printf("[%s]  sentinel-policy: %s\n", okLabel(rep.SentinelPolicy.Available), rep.SentinelPolicy.Detail)
	fmt.Printf("[%s]  macos-seatbelt: %s\n", okLabel(rep.MacOSSeatbelt.Available), rep.MacOSSeatbelt.Detail)
	fmt.Printf("[%s]  docker-kali-ebpf: %s\n", okLabel(rep.DockerKali.Available), rep.DockerKali.Detail)
	fmt.Printf("[%s]  ollama (%s): %s\n", okLabel(rep.Ollama.Available), rep.Ollama.BaseURL, rep.Ollama.Detail)
	fmt.Printf("[%s]  vector-memory (%s): %s\n", okLabel(rep.VectorMemory.Available), rep.VectorMemory.Path, rep.VectorMemory.Detail)
	return nil
}

func okLabel(ok bool) string {
	if ok {
		return "OK"
	}
	return "DOWN"
}

func runAudit(args []string) error {
	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	limit := fs.Int("limit", 50, "maximum number of entries to return")
	auditPath := fs.String("audit-log", defaultAuditLogPath, "path to JSONL audit log")
	if err := fs.Parse(args); err != nil {
		return err
	}

	log, err := storage.NewJSONLAuditLog(*auditPath)
	if err != nil {
		return err
	}
	entries, err := log.ReadAll()
	if err != nil {
		return err
	}
	// Return newest-first
	for i, j := 0, len(entries)-1; i < j; i, j = i+1, j-1 {
		entries[i], entries[j] = entries[j], entries[i]
	}
	if *limit > 0 && len(entries) > *limit {
		entries = entries[:*limit]
	}
	if entries == nil {
		entries = []storage.AuditEntry{}
	}
	out, _ := json.MarshalIndent(entries, "", "  ")
	fmt.Println(string(out))
	return nil
}

func runMemory(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: sentinel memory <add|search|list> [flags]")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	switch args[0] {
	case "add":
		fs := flag.NewFlagSet("memory add", flag.ContinueOnError)
		text := fs.String("text", "", "memory summary text to store")
		dbPath := fs.String("db", defaultMemoryDBPath, "SQLite vector memory path")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if strings.TrimSpace(*text) == "" {
			return fmt.Errorf("--text is required")
		}
		vs, err := storage.NewVectorStore(*dbPath)
		if err != nil {
			return err
		}
		defer vs.Close()

		embedder := storage.NewLocalHashEmbedder(storage.DefaultEmbeddingDim)
		rec, err := vs.AddTextMemory(ctx, embedder, *text, map[string]string{"source": "cli"})
		if err != nil {
			return err
		}
		out, _ := json.MarshalIndent(rec, "", "  ")
		fmt.Println(string(out))
		return nil

	case "search":
		fs := flag.NewFlagSet("memory search", flag.ContinueOnError)
		query := fs.String("query", "", "semantic search query")
		limit := fs.Int("limit", 5, "number of top matches to return")
		dbPath := fs.String("db", defaultMemoryDBPath, "SQLite vector memory path")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if strings.TrimSpace(*query) == "" {
			return fmt.Errorf("--query is required")
		}
		vs, err := storage.NewVectorStore(*dbPath)
		if err != nil {
			return err
		}
		defer vs.Close()

		embedder := storage.NewLocalHashEmbedder(storage.DefaultEmbeddingDim)
		hits, err := vs.SearchText(ctx, embedder, *query, *limit)
		if err != nil {
			return err
		}
		if hits == nil {
			hits = []storage.ScoredMemory{}
		}
		out, _ := json.MarshalIndent(hits, "", "  ")
		fmt.Println(string(out))
		return nil

	case "list":
		fs := flag.NewFlagSet("memory list", flag.ContinueOnError)
		limit := fs.Int("limit", 20, "number of recent records to return")
		dbPath := fs.String("db", defaultMemoryDBPath, "SQLite vector memory path")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		vs, err := storage.NewVectorStore(*dbPath)
		if err != nil {
			return err
		}
		defer vs.Close()

		recs, err := vs.Recent(*limit)
		if err != nil {
			return err
		}
		if recs == nil {
			recs = []storage.MemoryRecord{}
		}
		out, _ := json.MarshalIndent(recs, "", "  ")
		fmt.Println(string(out))
		return nil

	default:
		return fmt.Errorf("unknown memory subcommand %q (expected add|search|list)", args[0])
	}
}

func runRoles() {
	fmt.Println("Sentinel-IA 5-Agent Hierarchy:")
	for _, r := range agent.DefaultRoles() {
		fmt.Printf("  - %-20s | %-34s | %s\n", r.Role, r.Title, r.Stack)
		fmt.Printf("    %s\n", r.Responsibility)
	}
}

func runWorker() error {
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		var env protocol.TaskEnvelope
		if err := json.Unmarshal(scanner.Bytes(), &env); err != nil {
			errEnv, _ := protocol.NewEnvelope("err-decode", protocol.MsgError, protocol.RoleCoreEngineer, protocol.RoleArchitect, "", map[string]string{"error": err.Error()})
			b, _ := json.Marshal(errEnv)
			fmt.Printf("%s\n", b)
			continue
		}
		reply, err := protocol.NewEnvelope(
			"pong-"+env.ID,
			protocol.MsgWorkerPong,
			env.To,
			env.From,
			env.CorrelationID,
			map[string]any{
				"ack_id": env.ID,
				"pid":    os.Getpid(),
				"status": "worker_ready",
			},
		)
		if err != nil {
			return err
		}
		b, err := json.Marshal(reply)
		if err != nil {
			return err
		}
		fmt.Printf("%s\n", b)
	}
	return scanner.Err()
}

func defaultGardenPaths() []string {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	return []string{
		filepath.Join(home, "Projects"),
		filepath.Join(home, "Desktop"),
	}
}

func attachAutoMemory(conclave *security.Conclave, dbPath string) func() {
	vs, err := storage.NewVectorStore(dbPath)
	if err != nil {
		return func() {}
	}
	conclave.SetMemoryStore(vs, storage.NewLocalHashEmbedder(storage.DefaultEmbeddingDim))
	return func() { _ = vs.Close() }
}

func runKali(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: sentinel kali <up|exec|down> [flags]")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	switch args[0] {
	case "up":
		fs := flag.NewFlagSet("kali up", flag.ContinueOnError)
		project := fs.String("project", "", "project directory to bind-mount at /workspace (required)")
		image := fs.String("image", runtime.DefaultKaliImage, "Docker image to use for the container")
		internal := fs.Bool("internal", false, "isolate sentinel-net with Internal=true (blocks internet egress)")
		name := fs.String("name", runtime.DefaultContainerName, "container name")
		netRaw := fs.Bool("net-raw", false, "grant NET_RAW capability for raw socket scans")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *project == "" {
			if defaults := defaultGardenPaths(); len(defaults) > 0 {
				*project = defaults[0]
			}
		}
		dockerCli, err := runtime.NewDockerClient("")
		if err != nil {
			return err
		}
		rm := runtime.NewRuntimeManager(dockerCli)
		cfg := runtime.DefaultKaliConfig(*project)
		cfg.Image = *image
		cfg.Internal = *internal
		cfg.ContainerName = *name
		cfg.AllowNetRaw = *netRaw

		kc, err := rm.CreateKaliContainer(ctx, cfg)
		if err != nil {
			return err
		}
		out, _ := json.MarshalIndent(map[string]any{
			"id":           kc.ID,
			"name":         kc.Name,
			"network":      kc.NetworkName,
			"internal":     kc.Internal,
			"ip_addr":      kc.IPAddr,
			"project_path": kc.ProjectPath,
			"workspace":    runtime.DefaultWorkspaceMount,
		}, "", "  ")
		fmt.Println(string(out))
		return nil

	case "down":
		fs := flag.NewFlagSet("kali down", flag.ContinueOnError)
		id := fs.String("id", "", "container ID")
		name := fs.String("name", runtime.DefaultContainerName, "container name")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		target := *id
		if target == "" {
			target = *name
		}
		dockerCli, err := runtime.NewDockerClient("")
		if err != nil {
			return err
		}
		rm := runtime.NewRuntimeManager(dockerCli)
		if err := rm.DestroyByNameOrID(ctx, target); err != nil {
			return err
		}
		fmt.Printf("Destroyed Kali container: %s\n", target)
		return nil

	case "exec":
		fs := flag.NewFlagSet("kali exec", flag.ContinueOnError)
		project := fs.String("project", "", "project directory to bind-mount at /workspace")
		image := fs.String("image", runtime.DefaultKaliImage, "Docker image to use for the container")
		internal := fs.Bool("internal", false, "isolate sentinel-net with Internal=true")
		name := fs.String("name", runtime.DefaultContainerName, "container name")
		netRaw := fs.Bool("net-raw", false, "grant NET_RAW capability")
		var targets, gardens, allowedTools stringList
		fs.Var(&targets, "target", "authorized target IP/CIDR/host")
		fs.Var(&gardens, "garden", "authorized User Garden directory")
		fs.Var(&allowedTools, "allow-tool", "extra allowlisted tool binary name")
		auditPath := fs.String("audit-log", defaultAuditLogPath, "path to JSONL audit log")
		dbPath := fs.String("db", defaultMemoryDBPath, "SQLite vector memory path")

		flagArgs, cmdArgs := splitDoubleDash(args[1:])
		if err := fs.Parse(flagArgs); err != nil {
			return err
		}
		if len(cmdArgs) == 0 {
			cmdArgs = fs.Args()
		}
		if len(cmdArgs) == 0 {
			return fmt.Errorf("missing command (use `-- <cmd> [args...]`)")
		}
		if *project == "" {
			if defaults := defaultGardenPaths(); len(defaults) > 0 {
				*project = defaults[0]
			}
		}
		if len(gardens) == 0 {
			gardens = []string{*project}
		}

		bridge, err := security.NewPolicyBridge("")
		if err != nil {
			return err
		}
		auditLog, err := storage.NewJSONLAuditLog(*auditPath)
		if err != nil {
			return err
		}
		dockerCli, err := runtime.NewDockerClient("")
		if err != nil {
			return err
		}
		conclave := security.NewConclave(agent.NewMessageBus(), bridge, auditLog)
		conclave.SetRuntimeManager(runtime.NewRuntimeManager(dockerCli))
		closeMem := attachAutoMemory(conclave, *dbPath)
		defer closeMem()

		cfg := runtime.DefaultKaliConfig(*project)
		cfg.Image = *image
		cfg.Internal = *internal
		cfg.ContainerName = *name
		cfg.AllowNetRaw = *netRaw

		req := protocol.PolicyRequest{
			TargetOS:      "linux",
			ExecutionMode: "kali_container",
			Intent: protocol.ActionIntent{
				Command: cmdArgs[0],
				Args:    cmdArgs[1:],
				Cwd:     *project,
			},
			Scope: protocol.ScopeConfig{
				AllowedTargets:     targets,
				AllowedGardenPaths: gardens,
				AllowedTools:       allowedTools,
			},
		}

		rep, execOut, err := conclave.ExecuteInKali(ctx, protocol.RoleCoreEngineer, req, cfg)
		if err != nil {
			if rep.Decision.RuleID != "" && !rep.Decision.Allowed {
				b, _ := json.MarshalIndent(rep.Decision, "", "  ")
				fmt.Println(string(b))
				os.Exit(10)
			}
			return err
		}
		out, _ := json.MarshalIndent(map[string]any{
			"decision": rep.Decision,
			"exec":     execOut,
		}, "", "  ")
		fmt.Println(string(out))
		return nil

	default:
		return fmt.Errorf("unknown kali subcommand %q (expected up|exec|down)", args[0])
	}
}

func resolveLicenseStatus(filePath, pubKeyB64 string) licensing.LicenseStatus {
	if strings.TrimSpace(pubKeyB64) == "" {
		return licensing.LoadFromFile(filePath, nil, time.Now().UTC())
	}
	pub, err := licensing.ParsePublicKeyBase64(pubKeyB64)
	if err != nil {
		return licensing.CommunityStatus("invalid public key; running Community Edition (AGPL-3.0-only)")
	}
	return licensing.LoadFromFile(filePath, pub, time.Now().UTC())
}

func runLicense(args []string) error {
	if len(args) < 1 || args[0] != "status" {
		return fmt.Errorf("usage: sentinel license status [--file .sentinel/license.key] [--pubkey <b64>]")
	}
	fs := flag.NewFlagSet("license status", flag.ContinueOnError)
	filePath := fs.String("file", defaultLicensePath, "path to signed Enterprise license token")
	pubKey := fs.String("pubkey", os.Getenv("SENTINEL_LICENSE_PUBKEY"), "base64-encoded Ed25519 public key")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	status := resolveLicenseStatus(*filePath, *pubKey)
	out, _ := json.MarshalIndent(status, "", "  ")
	fmt.Println(string(out))
	return nil
}

func runPlanCLI(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: sentinel plan <list|run> [flags]")
	}
	switch args[0] {
	case "list":
		fs := flag.NewFlagSet("plan list", flag.ContinueOnError)
		dir := fs.String("dir", defaultPlansDir, "directory containing Conclave Plan JSON files")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		list, err := plans.ListPlans(*dir)
		if err != nil {
			return err
		}
		if list == nil {
			list = []*plans.ConclavePlan{}
		}
		out, _ := json.MarshalIndent(list, "", "  ")
		fmt.Println(string(out))
		return nil

	case "run":
		fs := flag.NewFlagSet("plan run", flag.ContinueOnError)
		filePath := fs.String("file", "", "path to Conclave Plan JSON file")
		var targets, gardens stringList
		fs.Var(&targets, "target", "authorized target IP/CIDR/host")
		fs.Var(&gardens, "garden", "authorized User Garden directory")
		auditPath := fs.String("audit-log", defaultAuditLogPath, "path to JSONL audit log")
		dbPath := fs.String("db", defaultMemoryDBPath, "SQLite vector memory path")
		licPath := fs.String("license", defaultLicensePath, "path to signed Enterprise license token")
		pubKey := fs.String("pubkey", os.Getenv("SENTINEL_LICENSE_PUBKEY"), "base64-encoded Ed25519 public key")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if strings.TrimSpace(*filePath) == "" {
			return fmt.Errorf("--file is required")
		}
		if len(gardens) == 0 {
			gardens = defaultGardenPaths()
		}
		plan, err := plans.LoadPlan(*filePath)
		if err != nil {
			return err
		}
		bridge, err := security.NewPolicyBridge("")
		if err != nil {
			return err
		}
		auditLog, err := storage.NewJSONLAuditLog(*auditPath)
		if err != nil {
			return err
		}
		conclave := security.NewConclave(agent.NewMessageBus(), bridge, auditLog)
		closeMem := attachAutoMemory(conclave, *dbPath)
		defer closeMem()

		licStatus := resolveLicenseStatus(*licPath, *pubKey)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		rep, err := plans.RunPlan(ctx, plan, conclave, protocol.ScopeConfig{
			AllowedTargets:     targets,
			AllowedGardenPaths: gardens,
		}, licStatus)
		if err != nil {
			return err
		}
		out, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Println(string(out))
		if rep.Denied > 0 {
			os.Exit(10)
		}
		return nil

	default:
		return fmt.Errorf("unknown plan subcommand %q (expected list|run)", args[0])
	}
}

func runDebtRadar(args []string) error {
	fs := flag.NewFlagSet("debt-radar", flag.ContinueOnError)
	targetPath := fs.String("path", ".", "file or repository directory to scan")
	asJSON := fs.Bool("json", false, "output structured JSON report")
	binPath := fs.String("bin", os.Getenv("DEBT_RADAR_BIN"), "optional path to external debt-radar binary")
	baseURL := fs.String("url", os.Getenv("DEBT_RADAR_URL"), "optional loopback debt-radar HTTP URL")
	saveMem := fs.Bool("save-memory", false, "store scan summary in local SQLite vector memory")
	dbPath := fs.String("db", defaultMemoryDBPath, "SQLite vector memory path")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg := integrations.DefaultDebtRadarConfig()
	cfg.BinaryPath = strings.TrimSpace(*binPath)
	cfg.BaseURL = strings.TrimSpace(*baseURL)
	cli := integrations.NewDebtRadarClient(cfg, nil)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	rep, err := cli.Scan(ctx, *targetPath)
	if err != nil {
		return err
	}
	if *saveMem {
		if vs, merr := storage.NewVectorStore(*dbPath); merr == nil {
			summary := fmt.Sprintf("Debt-Radar scan %s (mode=%s, score=%d, files=%d, critical=%d, high=%d, medium=%d, low=%d)",
				rep.TargetPath, rep.Mode, rep.Score, rep.ScannedFiles, rep.Summary.Critical, rep.Summary.High, rep.Summary.Medium, rep.Summary.Low)
			_, _ = vs.AddTextMemory(ctx, storage.NewLocalHashEmbedder(storage.DefaultEmbeddingDim), summary, map[string]string{"source": "debt-radar"})
			_ = vs.Close()
		}
	}

	if *asJSON {
		out, err := json.MarshalIndent(rep, "", "  ")
		if err != nil {
			return err
		}
		fmt.Println(string(out))
		return nil
	}

	fmt.Printf("=== Sentinel-IA × Debt-Radar (%s) ===\n", rep.Mode)
	fmt.Printf("Target: %s | Files: %d | Score: %d/100\n", rep.TargetPath, rep.ScannedFiles, rep.Score)
	fmt.Printf("Findings: total=%d (critical=%d high=%d medium=%d low=%d)\n",
		rep.Summary.Total, rep.Summary.Critical, rep.Summary.High, rep.Summary.Medium, rep.Summary.Low)
	for _, f := range rep.Findings {
		fmt.Printf("  [%s] %s %s:%d — %s\n", strings.ToUpper(f.Severity), f.RuleID, f.File, f.Line, f.Message)
	}
	return nil
}

func runMCP(args []string) error {
	fs := flag.NewFlagSet("mcp", flag.ContinueOnError)
	auditPath := fs.String("audit-log", defaultAuditLogPath, "path to JSONL audit log")
	dbPath := fs.String("db", defaultMemoryDBPath, "SQLite vector memory path")
	licPath := fs.String("license", defaultLicensePath, "path to signed Enterprise license token")
	pubKey := fs.String("pubkey", os.Getenv("SENTINEL_LICENSE_PUBKEY"), "base64-encoded Ed25519 public key")
	var gardens stringList
	fs.Var(&gardens, "garden", "authorized User Garden directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if len(gardens) == 0 {
		gardens = defaultGardenPaths()
	}

	srv := mcpserver.New(mcpserver.Config{
		AuditLogPath:   *auditPath,
		MemoryDBPath:   *dbPath,
		LicensePath:    *licPath,
		LicensePubKey:  *pubKey,
		AllowedGardens: gardens,
	})
	return srv.Serve(context.Background(), os.Stdin, os.Stdout)
}

func runAsk(args []string) error {
	fs := flag.NewFlagSet("ask", flag.ContinueOnError)
	model := fs.String("model", "llama3.2", "Ollama model name")
	ollamaURL := fs.String("ollama", "", "Ollama base URL (default: OLLAMA_HOST or http://127.0.0.1:11434)")
	prompt := fs.String("prompt", "", "natural language task prompt")
	timeout := fs.Duration("timeout", 120*time.Second, "Ollama request timeout (e.g. 60s, 2m)")
	var targets, gardens stringList
	fs.Var(&targets, "target", "authorized target IP/CIDR/host")
	fs.Var(&gardens, "garden", "authorized User Garden directory")
	auditPath := fs.String("audit-log", defaultAuditLogPath, "path to JSONL audit log")
	dbPath := fs.String("db", defaultMemoryDBPath, "SQLite vector memory path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*prompt) == "" {
		return fmt.Errorf("--prompt is required")
	}
	if len(gardens) == 0 {
		gardens = defaultGardenPaths()
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	llm := ollama.NewClient(*ollamaURL)
	llm.HTTPClient.Timeout = *timeout
	intent, err := llm.ProposeAction(ctx, *model, *prompt)
	if err != nil {
		return err
	}
	if intent.Cwd == "" && len(gardens) > 0 {
		intent.Cwd = gardens[0]
	}

	bridge, err := security.NewPolicyBridge("")
	if err != nil {
		return err
	}
	auditLog, err := storage.NewJSONLAuditLog(*auditPath)
	if err != nil {
		return err
	}
	conclave := security.NewConclave(agent.NewMessageBus(), bridge, auditLog)
	closeMem := attachAutoMemory(conclave, *dbPath)
	defer closeMem()

	rep, err := conclave.Review(ctx, protocol.RoleIntegrationLead, protocol.PolicyRequest{
		TargetOS: "auto",
		Intent:   intent,
		Scope: protocol.ScopeConfig{
			AllowedTargets:     targets,
			AllowedGardenPaths: gardens,
		},
	})
	if err != nil {
		return err
	}

	out, _ := json.MarshalIndent(map[string]any{
		"proposed_intent": intent,
		"conclave":        rep.Decision,
	}, "", "  ")
	fmt.Println(string(out))
	if !rep.Decision.Allowed {
		os.Exit(10)
	}
	return nil
}

func splitDoubleDash(args []string) (flagArgs []string, cmdArgs []string) {
	for i, a := range args {
		if a == "--" {
			return args[:i], args[i+1:]
		}
	}
	return args, nil
}

func runEvalOrExec(execute bool, args []string) error {
	fs := flag.NewFlagSet("sentinel-policy-cli", flag.ContinueOnError)
	targetOS := fs.String("os", "auto", "target OS: auto | macos | linux")
	mode := fs.String("mode", "", "execution mode: native_sandbox | kali_container")
	cwd := fs.String("cwd", "", "working directory")
	var targets, gardens, allowedTools stringList
	fs.Var(&targets, "target", "authorized target IP/CIDR/host (repeatable or comma-separated)")
	fs.Var(&gardens, "garden", "authorized User Garden directory (repeatable or comma-separated)")
	fs.Var(&allowedTools, "allow-tool", "extra allowlisted tool binary name")
	auditPath := fs.String("audit-log", defaultAuditLogPath, "path to JSONL audit log")
	dbPath := fs.String("db", defaultMemoryDBPath, "SQLite vector memory path")

	flagArgs, cmdArgs := splitDoubleDash(args)
	if err := fs.Parse(flagArgs); err != nil {
		return err
	}
	if len(cmdArgs) == 0 {
		cmdArgs = fs.Args()
	}
	if len(cmdArgs) == 0 {
		return fmt.Errorf("missing command (use `-- <cmd> [args...]`)")
	}

	if len(gardens) == 0 {
		gardens = defaultGardenPaths()
	}
	if *cwd == "" && len(gardens) > 0 {
		*cwd = gardens[0]
	}

	bridge, err := security.NewPolicyBridge("")
	if err != nil {
		return err
	}
	bus := agent.NewMessageBus()
	auditLog, err := storage.NewJSONLAuditLog(*auditPath)
	if err != nil {
		return err
	}
	conclave := security.NewConclave(bus, bridge, auditLog)
	closeMem := attachAutoMemory(conclave, *dbPath)
	defer closeMem()

	req := protocol.PolicyRequest{
		TargetOS:      *targetOS,
		ExecutionMode: *mode,
		Intent: protocol.ActionIntent{
			Command: cmdArgs[0],
			Args:    cmdArgs[1:],
			Cwd:     *cwd,
		},
		Scope: protocol.ScopeConfig{
			AllowedTargets:     targets,
			AllowedGardenPaths: gardens,
			AllowedTools:       allowedTools,
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	report, err := conclave.Review(ctx, protocol.RoleCoreEngineer, req)
	if err != nil {
		return err
	}

	if !execute {
		out, _ := json.MarshalIndent(report.Decision, "", "  ")
		fmt.Println(string(out))
		if !report.Decision.Allowed {
			os.Exit(10)
		}
		return nil
	}

	routedReq, _ := security.RouteRequest(req)
	res, err := bridge.Execute(ctx, routedReq)
	if err != nil {
		return err
	}
	res.Decision.Runtime = report.Decision.Runtime
	out, _ := json.MarshalIndent(res, "", "  ")
	fmt.Println(string(out))
	return nil
}

func runDemo() error {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	fmt.Println("=== Sentinel-IA Demo (Phase 1 Core + Phase 2 Policy + Phase 3 Routing + Phase 4 Memory) ===")

	// Show runtimes
	macRT := integrations.NewNativeMacOSRuntime().Status(ctx)
	kaliRT := integrations.NewDockerKaliRuntime().Status(ctx)
	fmt.Printf("[Runtime] %s (available=%v) — %s\n", macRT.Name, macRT.Available, macRT.Description)
	fmt.Printf("[Runtime] %s (available=%v) — %s\n\n", kaliRT.Name, kaliRT.Available, kaliRT.Description)

	// Phase 1: MessageBus + AgentManager + real child worker process round-trip
	bus := agent.NewMessageBus()
	mgr := agent.NewAgentManager(bus)
	auditor := agent.NewSecuritySpecialistAgent()
	mgr.Register(auditor)
	if err := mgr.StartAll(ctx); err != nil {
		return err
	}

	selfExe, err := os.Executable()
	if err != nil {
		return err
	}
	proc, err := mgr.SpawnProcess(ctx, selfExe, "worker")
	if err != nil {
		return err
	}
	pingEnv, err := protocol.NewEnvelope(
		"ping-001",
		protocol.MsgWorkerPing,
		protocol.RoleArchitect,
		protocol.RoleCoreEngineer,
		"demo-phase1",
		map[string]string{"task": "handshake"},
	)
	if err != nil {
		return err
	}
	if err := proc.SendMessage(pingEnv); err != nil {
		return err
	}
	pongEnv, err := proc.ReadEnvelope()
	if err != nil {
		return err
	}
	_ = proc.Close()
	fmt.Printf("[Phase 1] Worker spawned & replied: type=%s id=%s payload=%s\n\n", pongEnv.Type, pongEnv.ID, string(pongEnv.Payload))

	// Phase 2, 3 & 4: Conclave cross-review + auto-routing + SQLite vector memory
	bridge, err := security.NewPolicyBridge("")
	if err != nil {
		return err
	}
	auditLog, err := storage.NewJSONLAuditLog(defaultAuditLogPath)
	if err != nil {
		return err
	}
	conclave := security.NewConclave(bus, bridge, auditLog)
	closeMem := attachAutoMemory(conclave, defaultMemoryDBPath)
	defer closeMem()

	garden := "/Users/demo/Projects"
	scope := protocol.ScopeConfig{
		AllowedTargets:     []string{"203.0.113.0/24"},
		AllowedGardenPaths: []string{garden},
	}

	cases := []struct {
		label string
		req   protocol.PolicyRequest
	}{
		{
			label: "auto safe ls in User Garden",
			req: protocol.PolicyRequest{
				TargetOS: "auto",
				Intent:   protocol.ActionIntent{Command: "ls", Args: []string{"-la"}, Cwd: garden},
				Scope:    scope,
			},
		},
		{
			label: "macOS block rm -rf /",
			req: protocol.PolicyRequest{
				TargetOS: "macos", ExecutionMode: "native_sandbox",
				Intent: protocol.ActionIntent{Command: "rm", Args: []string{"-rf", "/"}, Cwd: garden},
				Scope:  scope,
			},
		},
		{
			label: "macOS block ~/.ssh/id_rsa",
			req: protocol.PolicyRequest{
				TargetOS: "macos", ExecutionMode: "native_sandbox",
				Intent: protocol.ActionIntent{Command: "cat", Args: []string{"~/.ssh/id_rsa"}, Cwd: garden},
				Scope:  scope,
			},
		},
		{
			label: "macOS block garden escape (..)",
			req: protocol.PolicyRequest{
				TargetOS: "macos", ExecutionMode: "native_sandbox",
				Intent: protocol.ActionIntent{Command: "echo", Args: []string{"x"}, Cwd: garden, WritePaths: []string{garden + "/../../etc/hosts"}},
				Scope:  scope,
			},
		},
		{
			label: "macOS Anti-Self-Scan (127.0.0.1)",
			req: protocol.PolicyRequest{
				TargetOS: "macos", ExecutionMode: "native_sandbox",
				Intent: protocol.ActionIntent{Command: "nmap", Args: []string{"-sV", "127.0.0.1"}, Cwd: garden},
				Scope:  scope,
			},
		},
		{
			label: "macOS block out-of-scope nmap",
			req: protocol.PolicyRequest{
				TargetOS: "macos", ExecutionMode: "native_sandbox",
				Intent: protocol.ActionIntent{Command: "nmap", Args: []string{"-sV", "10.0.0.5"}, Cwd: garden},
				Scope:  scope,
			},
		},
		{
			label: "auto ROE nmap -> Kali/eBPF",
			req: protocol.PolicyRequest{
				TargetOS: "auto",
				Intent:   protocol.ActionIntent{Command: "nmap", Args: []string{"-sV", "203.0.113.10"}, Cwd: garden},
				Scope:    scope,
			},
		},
		{
			label: "auto ROE gobuster -> Kali/eBPF",
			req: protocol.PolicyRequest{
				TargetOS: "auto",
				Intent:   protocol.ActionIntent{Command: "gobuster", Args: []string{"dir", "-u", "http://203.0.113.20"}, Cwd: garden},
				Scope:    scope,
			},
		},
	}

	fmt.Println("[Phase 2 & 3] Conclave Policy Decisions & Runtime Routing:")
	fmt.Printf("  %-34s | %-5s | %-16s | %-34s | %s\n", "CASE", "DEC", "RUNTIME", "RULE_ID", "ARTIFACT")
	fmt.Println("  " + strings.Repeat("-", 122))
	for _, c := range cases {
		rep, err := conclave.Review(ctx, protocol.RoleCoreEngineer, c.req)
		if err != nil {
			return fmt.Errorf("%s: %w", c.label, err)
		}
		verdict := "DENY"
		if rep.Decision.Allowed {
			verdict = "ALLOW"
		}
		artifact := "-"
		if rep.Decision.SeatbeltProfile != nil {
			artifact = "seatbelt(.sb)"
		} else if rep.Decision.EbpfPolicy != nil {
			artifact = "ebpf-spec(" + rep.Decision.EbpfPolicy.NetworkIsolation + ")"
		}
		fmt.Printf("  %-34s | %-5s | %-16s | %-34s | %s\n",
			c.label, verdict, rep.Decision.Runtime, rep.Decision.RuleID, artifact)
	}

	proposals, verdicts := auditor.Counts()
	fmt.Printf("\n[Conclave] Auditor saw %d proposals and %d verdicts | Audit log: %s\n",
		proposals, verdicts, auditLog.Path())

	if vs, err := storage.NewVectorStore(defaultMemoryDBPath); err == nil {
		embedder := storage.NewLocalHashEmbedder(storage.DefaultEmbeddingDim)
		if hits, herr := vs.SearchText(ctx, embedder, "nmap 203.0.113.10", 1); herr == nil && len(hits) > 0 {
			fmt.Printf("[Phase 4] Vector Memory top recall (score=%.3f): %s\n", hits[0].Score, hits[0].Record.Summary)
		}
		_ = vs.Close()
	}

	_ = mgr.StopAll()
	return nil
}
