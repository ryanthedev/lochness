package main

import (
	"context"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/ryanthedev/lochness/internal/spawner"
)

func main() {
	var (
		listen     = flag.String("listen", envOr("SPAWNER_LISTEN", "100.64.0.1:8090"), "tailnet IP:port to bind (refuses 0.0.0.0/public IPs)")
		serverURL  = flag.String("server", envOr("LOCHNESS_SERVER_URL", ""), "lochness control server URL (e.g. https://vpn.example.com)")
		serverKey  = flag.String("server-key", envOr("LOCHNESS_SERVER_KEY", ""), "pinned server mkey (optional)")
		adminURL   = flag.String("admin-url", envOr("LOCHNESS_ADMIN_URL", ""), "lochness-server admin API URL (defaults to --server)")
		adminKey   = flag.String("admin-key", envOr("LOCHNESS_ADMIN_KEY", ""), "lochness-server admin Bearer API key")
		statePath  = flag.String("state", envOr("SPAWNER_STATE", "/var/lib/lochness-spawner/state.json"), "state file path")
		maxInst    = flag.Int("max-instances", 3, "maximum concurrent ephemeral exit nodes")
		defaultTTL = flag.Duration("default-ttl", spawner.DefaultTTL, "default auto-destroy TTL")
		tagsFlag   = flag.String("tags", envOr("SPAWNER_NODE_TAGS", ""), "comma-separated tags for spawned exit nodes")
	)
	flag.Parse()

	if err := spawner.ValidateTailnetBind(*listen); err != nil {
		log.Fatalf("lochness-spawner: %v", err)
	}
	if *serverURL == "" || *adminKey == "" {
		log.Fatal("lochness-spawner: --server (LOCHNESS_SERVER_URL) and --admin-key (LOCHNESS_ADMIN_KEY) are required")
	}
	admURL := *adminURL
	if admURL == "" {
		admURL = *serverURL
	}

	var providers []spawner.Provider
	if tok := os.Getenv("FLY_API_TOKEN"); tok != "" {
		fp, err := spawner.NewFlyProvider(spawner.FlyConfig{
			Token: tok,
			App:   os.Getenv("FLY_APP"),
			Image: os.Getenv("FLY_EXIT_IMAGE"),
		})
		if err != nil {
			log.Fatalf("lochness-spawner: %v", err)
		}
		providers = append(providers, fp)
	}
	if tok := os.Getenv("LINODE_TOKEN"); tok != "" {
		lp, err := spawner.NewLinodeProvider(spawner.LinodeConfig{
			Token:     tok,
			BinaryURL: os.Getenv("LINODE_BINARY_URL"),
		})
		if err != nil {
			log.Fatalf("lochness-spawner: %v", err)
		}
		providers = append(providers, lp)
	}
	if len(providers) == 0 {
		log.Fatal("lochness-spawner: configure at least one provider (FLY_API_TOKEN + FLY_APP + FLY_EXIT_IMAGE, or LINODE_TOKEN)")
	}

	var tags []string
	for _, t := range strings.Split(*tagsFlag, ",") {
		if t = strings.TrimSpace(t); t != "" {
			tags = append(tags, t)
		}
	}

	mgr, err := spawner.NewManager(spawner.ManagerConfig{
		ServerURL:    *serverURL,
		ServerKey:    *serverKey,
		StatePath:    *statePath,
		NodeTags:     tags,
		DefaultTTL:   *defaultTTL,
		MaxInstances: *maxInst,
		Admin:        spawner.NewHTTPAdminClient(admURL, *adminKey, nil),
		Providers:    providers,
	})
	if err != nil {
		log.Fatalf("lochness-spawner: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go mgr.RunReaper(ctx, time.Minute)

	srv := &http.Server{
		Addr:              *listen,
		Handler:           mgr.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	shutdownDone := make(chan struct{})
	go func() {
		defer close(shutdownDone)
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutCtx); err != nil {
			log.Printf("lochness-spawner: shutdown: %v", err)
		}
	}()

	log.Printf("lochness-spawner listening on http://%s (tailnet-only, %d provider(s), max %d active)", *listen, len(providers), *maxInst)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		stop()
		<-shutdownDone
		mgr.Wait()
		log.Fatalf("lochness-spawner: %v", err)
	}
	<-shutdownDone
	mgr.Wait()
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
