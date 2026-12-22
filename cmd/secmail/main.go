// Command secmail runs the secure mail gateway.
//
//	secmail -config config.yaml                          # all components
//	secmail -config config.yaml -components smtp         # SMTP proxy only
//	secmail -config config.yaml -components portal,api,worker
//	secmail dkim-keygen -out dkim.key                    # print DNS record
//	secmail validate-config -config config.yaml          # check config, exit
package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"runtime/debug"
	"strings"
	"sync"
	"syscall"
	"time"
	_ "time/tzdata"

	"github.com/emersion/go-smtp"
	"github.com/redis/go-redis/v9"

	"github.com/yiyuhki/p2/internal/arc"
	"github.com/yiyuhki/p2/internal/config"
	"github.com/yiyuhki/p2/internal/digest"
	"github.com/yiyuhki/p2/internal/dkimutil"
	"github.com/yiyuhki/p2/internal/dlp"
	"github.com/yiyuhki/p2/internal/dmarc"
	"github.com/yiyuhki/p2/internal/dnsbl"
	"github.com/yiyuhki/p2/internal/gateway"
	"github.com/yiyuhki/p2/internal/greylist"
	"github.com/yiyuhki/p2/internal/internalapi"
	"github.com/yiyuhki/p2/internal/metrics"
	"github.com/yiyuhki/p2/internal/mimeproc"
	"github.com/yiyuhki/p2/internal/notify"
	"github.com/yiyuhki/p2/internal/outbound"
	"github.com/yiyuhki/p2/internal/portal"
	"github.com/yiyuhki/p2/internal/queue"
	"github.com/yiyuhki/p2/internal/ratelimit"
	"github.com/yiyuhki/p2/internal/service"
	"github.com/yiyuhki/p2/internal/smtpclient"
	"github.com/yiyuhki/p2/internal/spfutil"
	"github.com/yiyuhki/p2/internal/storage"
	"github.com/yiyuhki/p2/internal/store"
	"github.com/yiyuhki/p2/internal/tlsreload"
	"github.com/yiyuhki/p2/internal/webhook"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "dkim-keygen" {
		if err := dkimKeygen(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "validate-config" {
		if err := validateConfig(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}

	cfgPath := flag.String("config", "config.yaml", "path to YAML config")
	components := flag.String("components", "all", "comma list of smtp,portal,api,worker or all")
	flag.Parse()

	log := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	if err := run(*cfgPath, *components, log); err != nil {
		log.Error("fatal", "err", err)
		os.Exit(1)
	}
}

// startupReadyTimeout bounds how long the process waits for a dependency
// (database, storage, Redis) to become reachable at boot, smoothing over
// start-ordering races in orchestrated environments before failing.
const startupReadyTimeout = 30 * time.Second

// waitReady retries connect until it succeeds or the timeout elapses, backing
// off exponentially (1s→5s). It returns the last error on timeout.
func waitReady(ctx context.Context, log *slog.Logger, name string, timeout time.Duration, connect func(context.Context) error) error {
	deadline := time.Now().Add(timeout)
	delay := time.Second
	for attempt := 1; ; attempt++ {
		err := connect(ctx)
		if err == nil {
			if attempt > 1 {
				log.Info("dependency ready", "name", name, "attempts", attempt)
			}
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%s not ready after %s: %w", name, timeout, err)
		}
		log.Warn("dependency not ready, retrying", "name", name, "attempt", attempt, "err", err)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(delay):
		}
		if delay < 5*time.Second {
			delay *= 2
		}
	}
}

func run(cfgPath, components string, log *slog.Logger) error {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	for _, w := range cfg.Warnings {
		log.Warn("config: "+w, "path", cfgPath)
	}
	enabled := map[string]bool{}
	for _, c := range strings.Split(components, ",") {
		enabled[strings.TrimSpace(c)] = true
	}
	if enabled["all"] {
		enabled = map[string]bool{"smtp": true, "portal": true, "api": true, "worker": true}
	}
	loc, err := time.LoadLocation(cfg.Timezone)
	if err != nil {
		return fmt.Errorf("timezone: %w", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// ---- infrastructure ----
	var st store.Store
	switch cfg.Database.Type {
	case "postgres":
		pg, err := store.Open(ctx, store.PGOptions{
			DSN:             cfg.Database.DSN,
			MaxConns:        cfg.Database.MaxConns,
			MinConns:        cfg.Database.MinConns,
			MaxConnLifetime: cfg.Database.ConnMaxLifetime,
			ReadyTimeout:    startupReadyTimeout,
			Log:             log,
		})
		if err != nil {
			return err
		}
		st = pg
	case "memory":
		log.Warn("using in-memory database: data is lost on restart and not shared between processes")
		st = store.NewMemory()
	default:
		return fmt.Errorf("database.type: unknown %q", cfg.Database.Type)
	}
	defer st.Close()

	var obj storage.Storage
	if err := waitReady(ctx, log, "storage", startupReadyTimeout, func(ctx context.Context) error {
		o, err := storage.New(ctx, cfg.Storage)
		if err != nil {
			return err
		}
		obj = o
		return nil
	}); err != nil {
		return err
	}
	if cfg.Storage.EncryptionKey != "" {
		key, err := hex.DecodeString(cfg.Storage.EncryptionKey)
		if err != nil {
			return fmt.Errorf("storage.encryption_key: must be hex: %w", err)
		}
		if obj, err = storage.NewEncrypted(obj, key); err != nil {
			return err
		}
		log.Info("attachment at-rest encryption enabled (AES-256-GCM)")
	}

	var rdb *redis.Client
	var q queue.Queue
	var tickets portal.Tickets
	var codes portal.CodeStore
	switch cfg.Queue.Type {
	case "redis":
		rdb = redis.NewClient(&redis.Options{
			Addr: cfg.Redis.Addr, Password: cfg.Redis.Password, DB: cfg.Redis.DB,
			PoolSize:     cfg.Redis.PoolSize,
			DialTimeout:  5 * time.Second,
			ReadTimeout:  3 * time.Second,
			WriteTimeout: 3 * time.Second,
		})
		if err := waitReady(ctx, log, "redis", startupReadyTimeout, func(ctx context.Context) error {
			return rdb.Ping(ctx).Err()
		}); err != nil {
			return err
		}
		defer rdb.Close()
		q = queue.NewRedis(rdb, cfg.Queue.KeyPrefix, log)
		tickets = portal.NewRedisTickets(rdb, cfg.Queue.KeyPrefix)
		codes = portal.NewRedisCodes(rdb, cfg.Queue.KeyPrefix)
	case "memory":
		log.Warn("using in-memory queue: jobs are not visible to an external analyzer")
		q = queue.NewMemory()
		tickets = portal.NewMemoryTickets()
		codes = portal.NewMemoryCodes()
	default:
		return fmt.Errorf("queue.type: unknown %q", cfg.Queue.Type)
	}

	whOpts := webhook.Options{
		Timeout: cfg.Webhook.Timeout,
		Retries: cfg.Webhook.Retries,
		Backoff: cfg.Webhook.Backoff,
	}
	if dlq := webhook.NewFileDeadLetter(cfg.Webhook.DeadLetterFile); dlq != nil {
		whOpts.DeadLetter = dlq
	}
	wh := webhook.NewWithOptions(cfg.Webhook.URL, cfg.Webhook.Secret, whOpts, log)

	svc := service.New(st, obj, q, service.Options{
		PublicBaseURL:      cfg.Portal.PublicBaseURL,
		InternalBaseURL:    cfg.InternalAPI.AdvertiseURL,
		LinkTTL:            cfg.Portal.LinkTTL,
		AnalysisTimeout:    cfg.Analysis.Timeout,
		MaxAttempts:        cfg.Analysis.MaxAttempts,
		VerdictReuseWindow: cfg.Analysis.VerdictReuseWindow,
		AuditRetention:     cfg.Analysis.AuditRetention,
		Webhook:            wh,
		BlockedExtensions:  cfg.Rewrite.BlockedExtensions,
		NotifyRecipients:   cfg.Analysis.NotifyRecipients,
		Notifier:           notify.NewSMTPSender(upstreamOpts(cfg)),
		NotifyFrom:         cfg.Analysis.NotifyFrom,
	}, log)

	// ---- outbound DLP ----
	var outSvc *outbound.Service
	if cfg.Outbound.Enabled {
		if n := dlp.RemoveStaleTemp(); n > 0 {
			log.Warn("removed attachments a crashed process left in the temporary directory", "directories", n)
		}
		scanMemory := dlp.SetScanMemory(int64(cfg.DLP.ScanMemoryMB) << 20)
		parsers := dlp.SetParserLimits(dlp.ParserLimits{Procs: cfg.DLP.ParserProcesses, MemoryMB: cfg.DLP.ParserMemoryMB,
			Timeout: cfg.DLP.ParserTimeout})
		if os.Getenv("GOMEMLIMIT") == "" {
			// Collect garbage more often rather than use memory the parsers and
			// external tools need (soft: nothing fails above it).
			debug.SetMemoryLimit(max(dlp.SystemMemory()/2, 256<<20))
		}
		log.Info("dlp limits", "system_memory_mb", dlp.SystemMemory()>>20, "scan_memory_mb", scanMemory>>20,
			"parser_processes", parsers.Procs, "parser_memory_mb", parsers.MemoryMB, "parser_timeout", parsers.Timeout.String())
		rules := make([]dlp.Rule, 0, len(cfg.DLP.Rules))
		for _, r := range cfg.DLP.Rules {
			rules = append(rules, dlp.Rule(r))
		}
		var ocr dlp.OCROptions
		if o := cfg.DLP.OCR; o.Enabled {
			if err := dlp.CheckTesseract(o.Command, o.Languages); err != nil {
				return fmt.Errorf("dlp.ocr: %w", err)
			}
			ocr = dlp.OCROptions{
				Engine:    dlp.NewTesseract(o.Command, o.Languages, o.PSM, o.MaxProcesses),
				MaxImages: o.MaxImages, MinPixels: o.MinPixels, Timeout: o.Timeout,
				TotalTimeout: o.TotalTimeout, Concurrency: o.Concurrency,
			}
			log.Info("dlp OCR enabled", "engine", "tesseract", "languages", o.Languages)
		}
		o := cfg.DLP.OCR
		conv := dlp.DetectConverter(o.HEIFCommand, o.PDFRenderCommand, o.PDFTextCommand,
			o.PDFScaleTo, o.PDFMaxPages, o.MaxProcesses)
		dlp.SetArchiveTools(cfg.DLP.SevenZipCommand, o.MaxProcesses)
		archive := dlp.DetectArchiveTools(cfg.DLP.SevenZipCommand, 1)
		log.Info("dlp converters", "heif", orNone(conv.HEIFCmd), "pdf_render", orNone(conv.PDFToPPMCmd),
			"pdf_text", orNone(conv.PDFToTextCmd), "archive_7z", orNone(archive.SevenZip))
		combine := cfg.DLP.CombinePII == nil || *cfg.DLP.CombinePII
		scanner, err := dlp.NewScanner(dlp.Options{
			Disabled: cfg.DLP.Disabled, MinCounts: cfg.DLP.MinCounts, Rules: rules,
			ScanAttachments: cfg.DLP.ScanAttachments, Limits: dlp.DefaultLimits(), OCR: ocr,
			Converter:     conv,
			CombinePII:    combine,
			CombineMinPII: cfg.DLP.CombineMinPII,
			CombineBulk:   cfg.DLP.CombineBulk,
		})
		if err != nil {
			return err
		}
		outSvc = outbound.New(scanner, st, obj, notify.NewSMTPSender(upstreamOpts(cfg)), outbound.Options{
			Actions:                cfg.DLP.Actions,
			NotifySender:           cfg.DLP.NotifySender,
			Admins:                 cfg.DLP.Admins,
			NotifyFrom:             cfg.DLP.NotifyFrom,
			HoldTTL:                cfg.DLP.HoldTTL,
			PublicBaseURL:          cfg.Portal.PublicBaseURL,
			OwnDomains:             cfg.Outbound.SenderDomains,
			ExemptSenders:          cfg.DLP.ExemptSenders,
			ExemptRecipientDomains: cfg.DLP.ExemptRecipientDomains,
			ScanInternal:           cfg.DLP.ScanInternal,
			DryRun:                 cfg.DLP.DryRun,
			Webhook:                wh,
			NextHop:                nextHopOpts(cfg),
			Location:               loc,
		}, log)
	}

	// SIGHUP hot-reloads the tunable DLP policy (exempt lists, actions,
	// dry-run, scan-internal, blocked extensions) from the config file without
	// restarting listeners or reconnecting storage/DB.
	go func() {
		hup := make(chan os.Signal, 1)
		signal.Notify(hup, syscall.SIGHUP)
		defer signal.Stop(hup)
		for {
			select {
			case <-ctx.Done():
				return
			case <-hup:
				newCfg, err := config.Load(cfgPath)
				if err != nil {
					log.Error("config reload failed; keeping current policy", "err", err)
					continue
				}
				for _, w := range newCfg.Warnings {
					log.Warn("config: "+w, "path", cfgPath)
				}
				svc.SetBlockedExtensions(newCfg.Rewrite.BlockedExtensions)
				if outSvc != nil {
					outSvc.ReloadPolicy(outbound.Options{
						Actions:                newCfg.DLP.Actions,
						ExemptSenders:          newCfg.DLP.ExemptSenders,
						ExemptRecipientDomains: newCfg.DLP.ExemptRecipientDomains,
						DryRun:                 newCfg.DLP.DryRun,
						ScanInternal:           newCfg.DLP.ScanInternal,
					})
				}
				if changed := config.RestartNeeded(&cfg, &newCfg); len(changed) > 0 {
					log.Warn("changed settings need a restart to take effect", "settings", changed)
				}
				log.Info("config reloaded (dynamic DLP policy)", "path", cfgPath)
			}
		}
	}()

	var wg sync.WaitGroup
	errCh := make(chan error, 4)
	var shutdowns []func(context.Context) error

	// ---- SMTP proxy ----
	if enabled["smtp"] {
		var signer *dkimutil.Signer
		if cfg.DKIM.Sign {
			signer, err = dkimutil.LoadSigner(cfg.DKIM.Domain, cfg.DKIM.Selector, cfg.DKIM.PrivateKeyFile)
			if err != nil {
				return err
			}
		}
		var arcSealer *arc.Sealer
		if cfg.ARC.Sign {
			arcSealer, err = arc.LoadSealer(cfg.ARC.Domain, cfg.ARC.Selector, cfg.ARC.AuthservID, cfg.ARC.PrivateKeyFile)
			if err != nil {
				return err
			}
			log.Info("arc sealing enabled", "domain", cfg.ARC.Domain, "selector", cfg.ARC.Selector)
		}
		var spfChecker *spfutil.Checker
		if cfg.SPF.VerifyInbound {
			spfChecker = spfutil.New(nil, cfg.SPF.Timeout) // nil = system resolver
		}
		var dmarcEval *dmarc.Evaluator
		if cfg.DMARC.VerifyInbound {
			dmarcEval = dmarc.New(nil, cfg.DMARC.Timeout) // nil = system resolver
		}
		proc := gateway.NewProcessor(svc, gateway.ProcessorOptions{
			Hostname:  cfg.SMTP.Hostname,
			GatewayID: cfg.Rewrite.GatewayID,
			Rewrite: mimeproc.Options{
				KeepInlineImages:  cfg.Rewrite.KeepInlineImages,
				SignedPassthrough: cfg.Rewrite.SignedPolicy == config.PolicyPassthrough,
				EncryptedReject:   cfg.Rewrite.EncryptedPolicy == config.PolicyReject,
				Blocked:           svc.IsBlockedFilename,
			},
			LinkTTL:       cfg.Portal.LinkTTL,
			Location:      loc,
			VerifyDKIM:    cfg.DKIM.VerifyInbound,
			VerifySPF:     cfg.SPF.VerifyInbound,
			VerifyDMARC:   cfg.DMARC.VerifyInbound,
			EnforceDMARC:  cfg.DMARC.Enforce,
			StripOrigDKIM: cfg.DKIM.StripOriginal,
			Signer:        signer,
			ArcSealer:     arcSealer,
			SPF:           spfChecker,
			DMARC:         dmarcEval,
		}, log)
		beOpts := gateway.BackendOptions{
			RecipientDomains:  cfg.SMTP.AcceptedDomains,
			Upstream:          upstreamOpts(cfg),
			DataTimeout:       cfg.SMTP.DataTimeout,
			MaxConcurrentData: cfg.SMTP.MaxConcurrentData,
		}
		if bl := dnsbl.New(cfg.DNSBL.Zones, cfg.DNSBL.Timeout, nil, log); bl != nil {
			beOpts.ConnGate = dnsblGate{bl: bl}
			log.Info("dnsbl enabled", "zones", cfg.DNSBL.Zones)
		}
		if cfg.Greylist.Enabled {
			gl := greylist.New(cfg.Greylist.Delay, cfg.Greylist.Expiry)
			gl.SetLogger(log)
			beOpts.Greylist = gl
			log.Info("greylisting enabled", "delay", cfg.Greylist.Delay, "expiry", cfg.Greylist.Expiry)
			wg.Add(1)
			go func() {
				defer wg.Done()
				sweepEvery(ctx, time.Hour, gl.Sweep)
			}()
		}
		if rl := ratelimit.New(cfg.SMTP.RateLimitPerIPRPS, cfg.SMTP.RateLimitPerIPBurst); rl != nil {
			beOpts.RateLimit = rl
			log.Info("inbound per-IP rate limit enabled", "rps", cfg.SMTP.RateLimitPerIPRPS, "burst", cfg.SMTP.RateLimitPerIPBurst)
			wg.Add(1)
			go func() {
				defer wg.Done()
				sweepEvery(ctx, 10*time.Minute, func() { rl.Sweep(time.Hour) })
			}()
		}
		be := gateway.NewBackend(proc, beOpts, log)
		var tlsConf *tls.Config
		if cfg.SMTP.TLSCertFile != "" {
			// Reloaded when the files change (renewal) without a restart.
			rl, err := certReloader(ctx, &wg, log, "smtp", cfg.SMTP.TLSCertFile, cfg.SMTP.TLSKeyFile)
			if err != nil {
				return fmt.Errorf("smtp tls: %w", err)
			}
			tlsConf = &tls.Config{GetCertificate: rl.GetCertificate, MinVersion: tls.VersionTLS12}
		}
		shut, err := startSMTP(&wg, errCh, log, smtpParams{
			name: "inbound smtp proxy", addr: cfg.SMTP.Listen, backend: be, tls: tlsConf,
			cfg: cfg, maxMessageBytes: cfg.SMTP.MaxMessageBytes,
			maxConns: cfg.SMTP.MaxConnections, perIP: cfg.SMTP.MaxConnectionsPerIP,
		})
		if err != nil {
			return err
		}
		shutdowns = append(shutdowns, shut)

		if outSvc != nil {
			clients, err := gateway.ParsePrefixes(cfg.Outbound.AllowedClients)
			if err != nil {
				return fmt.Errorf("outbound.allowed_clients: %w", err)
			}
			obe := gateway.NewBackend(outSvc, gateway.BackendOptions{
				Name:           "outbound",
				SenderDomains:  cfg.Outbound.SenderDomains,
				AllowedClients: clients,
				Upstream:       nextHopOpts(cfg),
				DataTimeout:    cfg.SMTP.DataTimeout,
				// Clients are the few allow-listed internal servers: only the
				// global processing cap applies, not the per-client one.
				MaxConcurrentData:          cfg.SMTP.MaxConcurrentData,
				MaxConcurrentDataPerIP:     cfg.SMTP.MaxConcurrentData,
				MaxConcurrentDataPerSender: cfg.Outbound.SenderSlots(cfg.SMTP.MaxConcurrentData),
			}, log)
			// No per-IP cap: clients are the allow-listed internal servers.
			shut, err := startSMTP(&wg, errCh, log, smtpParams{
				name: "outbound DLP listener", addr: cfg.Outbound.Listen, backend: obe, tls: tlsConf,
				cfg: cfg, maxMessageBytes: cfg.Outbound.MaxMessageBytes,
				maxConns: cfg.SMTP.MaxConnections, perIP: 0,
			})
			if err != nil {
				return err
			}
			shutdowns = append(shutdowns, shut)
		}
	}

	// ---- public portal ----
	if enabled["portal"] {
		proxies, err := config.ParsePrefixes(cfg.Portal.TrustedProxies)
		if err != nil {
			return fmt.Errorf("portal.trusted_proxies: %w", err)
		}
		p := portal.New(st, obj, tickets, portal.Options{
			TrustedProxies:    proxies,
			TicketTTL:         cfg.Portal.TicketTTL,
			RateLimitRPS:      cfg.Portal.RateLimitRPS,
			RateLimitBurst:    cfg.Portal.RateLimitBurst,
			EnumPerIPBurst:    cfg.Portal.EnumPerIPBurst,
			EnumGlobalRPS:     cfg.Portal.EnumGlobalRPS,
			TrustProxyHeaders: cfg.Portal.TrustProxyHeaders,
			Location:          loc,
			PublicBaseURL:     cfg.Portal.PublicBaseURL,
			Auth: portal.AuthOptions{
				Mode:             cfg.Portal.Auth.Mode,
				SessionSecret:    []byte(cfg.Portal.Auth.SessionSecret),
				SessionTTL:       cfg.Portal.Auth.SessionTTL,
				AllowDomainUsers: cfg.Portal.Auth.AllowDomainUsers,
				AcceptedDomains:  cfg.SMTP.AcceptedDomains,
				TrustedHeader:    cfg.Portal.Auth.TrustedHeader,
				OTPTTL:           cfg.Portal.Auth.OTPTTL,
				OTPMaxAttempts:   cfg.Portal.Auth.OTPMaxAttempts,
				OTPResendAfter:   cfg.Portal.Auth.OTPResendAfter,
				SecureCookie:     strings.HasPrefix(cfg.Portal.PublicBaseURL, "https://"),
			},
			Codes:       codes,
			Mailer:      portal.NewSMTPMailer(upstreamOpts(cfg), cfg.Portal.Auth.OTPFrom),
			Holds:       holdReviewer(outSvc),
			DLPAdmins:   cfg.DLP.Admins,
			DLPAuditors: cfg.DLP.Auditors,
		}, log)
		log.Info("portal recipient authentication", "mode", cfg.Portal.Auth.Mode)
		var portalTLS *tls.Config
		if cfg.Portal.TLSCertFile != "" {
			rl, err := certReloader(ctx, &wg, log, "portal", cfg.Portal.TLSCertFile, cfg.Portal.TLSKeyFile)
			if err != nil {
				return fmt.Errorf("portal tls: %w", err)
			}
			portalTLS = &tls.Config{GetCertificate: rl.GetCertificate, MinVersion: tls.VersionTLS12}
		}
		stop, err := serveHTTP(&wg, errCh, log, "portal", cfg.Portal.Listen, p.Handler(), portalTLS, cfg.Portal.MaxConnectionsPerIP, proxies)
		if err != nil {
			return err
		}
		shutdowns = append(shutdowns, stop)
	}

	// ---- internal API for the analyzer ----
	if enabled["api"] && cfg.InternalAPI.Listen != "" {
		api := internalapi.New(st, obj, svc, cfg.InternalAPI.Token, log)
		if cfg.InternalAPI.AdminToken != "" {
			api.EnableAttachmentAdmin(cfg.InternalAPI.AdminToken)
		}
		if outSvc != nil && cfg.InternalAPI.AdminToken != "" {
			api.EnableDLPAdmin(cfg.InternalAPI.AdminToken, outSvc)
		}
		stop, err := serveHTTP(&wg, errCh, log, "internal-api", cfg.InternalAPI.Listen, api.Handler(), nil, cfg.InternalAPI.MaxConnectionsPerIP, nil)
		if err != nil {
			return err
		}
		shutdowns = append(shutdowns, stop)
	}

	// ---- background workers ----
	if enabled["worker"] {
		wg.Add(2)
		go func() {
			defer wg.Done()
			log.Info("verdict consumer started")
			q.ConsumeResults(ctx, svc.ResultHandler())
		}()
		go func() {
			defer wg.Done()
			log.Info("janitor started", "interval", cfg.Analysis.JanitorInterval)
			svc.Janitor(ctx, cfg.Analysis.JanitorInterval)
		}()
		if outSvc != nil {
			wg.Add(1)
			go func() {
				defer wg.Done()
				outSvc.Janitor(ctx, cfg.Analysis.JanitorInterval)
			}()
		}
		// Held-mail digest: periodic reminder of the review backlog.
		if cfg.DLP.Digest.Enabled {
			recipients := cfg.DLP.Digest.Recipients
			if len(recipients) == 0 {
				recipients = cfg.DLP.Admins
			}
			interval := cfg.DLP.Digest.Interval
			if interval <= 0 {
				interval = 24 * time.Hour
			}
			recipients, invalid := notify.FilterRecipients(recipients)
			if len(invalid) > 0 {
				log.Warn("dlp.digest: skipping recipients that are not plain mailboxes", "skipped", invalid)
			}
			dm := digest.New(st, notify.NewSMTPSender(upstreamOpts(cfg)), cfg.DLP.NotifyFrom, "보안메일", recipients, loc)
			if dm == nil {
				log.Warn("dlp.digest.enabled set but no notify_from/recipients; digest disabled")
			} else {
				log.Info("held-mail digest enabled", "interval", interval, "recipients", len(recipients))
				wg.Add(1)
				go func() {
					defer wg.Done()
					// Skip the immediate run sweepEvery would do, so a restart
					// does not fire a digest every boot; wait one interval first.
					t := time.NewTicker(interval)
					defer t.Stop()
					for {
						select {
						case <-ctx.Done():
							return
						case <-t.C:
							if err := dm.Send(ctx); err != nil {
								log.Warn("held-mail digest failed", "err", err)
							}
						}
					}
				}()
			}
		}
		// Optional in-process attachment analyzer (only present in a
		// -tags malengine build; startInProcAnalyzer is nil otherwise).
		if cfg.Analyzer.Enabled {
			if startInProcAnalyzer == nil {
				log.Warn("analyzer.enabled is set but secmail was built without -tags malengine; ignoring (use the external worker)")
			} else if err := startInProcAnalyzer(ctx, &wg, cfg.Analyzer, q, svc, obj, log); err != nil {
				return fmt.Errorf("in-process analyzer: %w", err)
			}
		}
	}

	select {
	case <-ctx.Done():
		log.Info("shutting down")
	case err = <-errCh:
		stop()
	}
	sctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	for _, fn := range shutdowns {
		fn(sctx)
	}
	wg.Wait()
	drainNotices(log, drainTimeout, svc, outSvc, wh)
	return err
}

// drainTimeout bounds how long shutdown waits for notices and webhook events
// once nothing produces new ones.
const drainTimeout = 5 * time.Second

// drainNotices waits for the notices being sent (a held mail's review link
// goes out in one) and the queued webhook events, at most d for all.
func drainNotices(log *slog.Logger, d time.Duration, svc *service.Service, outSvc *outbound.Service, wh *webhook.Notifier) {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	ok := svc.WaitNotices(ctx)
	if outSvc != nil {
		ok = outSvc.WaitNotices(ctx) && ok
	}
	if !ok {
		log.Warn("shutdown: notices still being sent are given up", "waited", d)
	}
	if n := wh.Close(ctx); n > 0 {
		log.Warn("shutdown: webhook events still being delivered are given up", "events", n)
	}
}

func upstreamOpts(cfg config.Config) smtpclient.Options {
	helo := cfg.Upstream.HeloName
	if helo == "" {
		helo = cfg.SMTP.Hostname
	}
	return smtpclient.Options{
		Addr:               cfg.Upstream.Addr,
		HeloName:           helo,
		StartTLS:           cfg.Upstream.StartTLS,
		InsecureSkipVerify: cfg.Upstream.InsecureSkipVerify,
		Timeout:            cfg.Upstream.Timeout,
	}
}

func orNone(s string) string {
	if s == "" {
		return "none (reported as uninspectable)"
	}
	return s
}

func nextHopOpts(cfg config.Config) smtpclient.Options {
	n := cfg.Outbound.NextHop
	if n.HeloName == "" {
		n.HeloName = cfg.SMTP.Hostname
	}
	return smtpclient.Options{Addr: n.Addr, HeloName: n.HeloName, StartTLS: n.StartTLS,
		InsecureSkipVerify: n.InsecureSkipVerify, Timeout: n.Timeout}
}

// holdReviewer avoids storing a typed nil in the interface.
func holdReviewer(s *outbound.Service) portal.HoldReviewer {
	if s == nil {
		return nil
	}
	return s
}

type smtpParams struct {
	name            string
	addr            string
	backend         smtp.Backend
	tls             *tls.Config
	cfg             config.Config
	maxMessageBytes int64
	maxConns        int
	perIP           int
}

// startSMTP configures a go-smtp server and serves it behind a connection
// limiter. It returns the server's Shutdown function.
func startSMTP(wg *sync.WaitGroup, errCh chan<- error, log *slog.Logger, p smtpParams) (func(context.Context) error, error) {
	srv := smtp.NewServer(p.backend)
	srv.Addr = p.addr
	srv.Domain = p.cfg.SMTP.Hostname
	srv.MaxMessageBytes = p.maxMessageBytes
	srv.MaxRecipients = p.cfg.SMTP.MaxRecipients
	srv.MaxLineLength = p.cfg.SMTP.MaxLineLength
	srv.ReadTimeout = p.cfg.SMTP.ReadTimeout
	srv.WriteTimeout = p.cfg.SMTP.WriteTimeout
	srv.EnableSMTPUTF8 = true
	srv.TLSConfig = p.tls

	ln, err := net.Listen("tcp", p.addr)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", p.name, err)
	}
	ll := gateway.NewLimitListener(ln, p.maxConns, p.perIP, log)
	ll.SessionTimeout = p.cfg.SMTP.MaxSessionDuration
	ln = ll

	wg.Add(1)
	go func() {
		defer wg.Done()
		log.Info(p.name+" listening", "addr", p.addr, "max_conns", p.maxConns, "max_conns_per_ip", p.perIP)
		if err := srv.Serve(ln); err != nil && !errors.Is(err, smtp.ErrServerClosed) {
			errCh <- fmt.Errorf("%s: %w", p.name, err)
		}
	}()
	return srv.Shutdown, nil
}

// sweepEvery calls fn immediately and then every interval until ctx is done.
func sweepEvery(ctx context.Context, interval time.Duration, fn func()) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			fn()
		}
	}
}

// certReloader loads a serving certificate that is reloaded when its files
// change (see tlsreload) and publishes the expiry of the certificate actually
// served to the TLS-cert-expiry gauge. A background check every
// tlsreload.DefaultInterval picks up a renewal even while no handshakes
// arrive, so the gauge follows it.
func certReloader(ctx context.Context, wg *sync.WaitGroup, log *slog.Logger, component, certFile, keyFile string) (*tlsreload.Reloader, error) {
	rl, err := tlsreload.New(certFile, keyFile, log.With("component", component), func(c *tls.Certificate) {
		metrics.SetCertExpiry(component, c.Leaf.NotAfter)
	})
	if err != nil {
		return nil, err
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		sweepEvery(ctx, tlsreload.DefaultInterval, func() { rl.Current() })
	}()
	return rl, nil
}

// HTTP listener limits for the portal and the internal API.
const (
	// httpReadHeaderTimeout and httpReadTimeout bound how long a request's
	// headers, and its headers plus body, may take to arrive: a client that
	// sends headers and Content-Length and then never sends the body
	// (slow-POST) loses the connection after httpReadTimeout. Response
	// streaming is not limited (WriteTimeout is deliberately unset), so large
	// file downloads are unaffected.
	httpReadHeaderTimeout = 10 * time.Second
	httpReadTimeout       = 30 * time.Second
	httpIdleTimeout       = 120 * time.Second
)

// newHTTPServer returns the http.Server used for the portal and the
// internal API, with readTimeout as its ReadTimeout.
func newHTTPServer(h http.Handler, readTimeout time.Duration) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: min(httpReadHeaderTimeout, readTimeout),
		ReadTimeout:       readTimeout,
		IdleTimeout:       httpIdleTimeout,
	}
}

// limitHTTPListener wraps ln with the per-client connection cap: at most
// perIP concurrent connections from one client (an IPv4 address or an IPv6
// /64), so a single host cannot hold every connection the process can serve
// within the timeouts above; 0 means unlimited (portal.max_connections_per_ip,
// internal_api.max_connections_per_ip). Clients in exempt (the portal's
// trusted reverse proxies, which carry everyone's connections) are not
// capped. A refused connection is closed without a reply (it may be about to
// start a TLS handshake).
func limitHTTPListener(ln net.Listener, log *slog.Logger, perIP int, exempt []netip.Prefix) net.Listener {
	ll := gateway.NewLimitListener(ln, 0, perIP, log)
	ll.RejectBanner = []byte{}
	ll.PerIPExempt = exempt
	return ll
}

// serveHTTP serves h on addr, over TLS when tlsConf is set (its
// GetCertificate supplies the certificate), behind the per-client connection
// cap of perIP (see limitHTTPListener).
func serveHTTP(wg *sync.WaitGroup, errCh chan<- error, log *slog.Logger, name, addr string, h http.Handler, tlsConf *tls.Config, perIP int, exempt []netip.Prefix) (func(context.Context) error, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	srv := newHTTPServer(h, httpReadTimeout)
	srv.TLSConfig = tlsConf
	log.Info(name+" connection cap", "max_conns_per_ip", perIP)
	serveHTTPOn(wg, errCh, log, name, srv, limitHTTPListener(ln, log, perIP, exempt))
	return srv.Shutdown, nil
}

// serveHTTPOn serves srv on ln in the background, over TLS when
// srv.TLSConfig is set.
func serveHTTPOn(wg *sync.WaitGroup, errCh chan<- error, log *slog.Logger, name string, srv *http.Server, ln net.Listener) {
	tlsEnabled := srv.TLSConfig != nil
	wg.Add(1)
	go func() {
		defer wg.Done()
		log.Info(name+" listening", "addr", ln.Addr().String(), "tls", tlsEnabled)
		var err error
		if tlsEnabled {
			err = srv.ServeTLS(ln, "", "")
		} else {
			err = srv.Serve(ln)
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("%s: %w", name, err)
		}
	}()
}

// dnsblGate adapts a dnsbl.Checker to gateway.ConnGate: a listed client IP is
// refused with 554, matching how other access-denied conditions reply.
type dnsblGate struct{ bl *dnsbl.Checker }

func (g dnsblGate) Gate(ctx context.Context, ip netip.Addr) *smtp.SMTPError {
	if listed, zone := g.bl.Listed(ctx, ip); listed {
		return &smtp.SMTPError{Code: 554, EnhancedCode: smtp.EnhancedCode{5, 7, 1},
			Message: "Client host [" + ip.String() + "] blocked by " + zone}
	}
	return nil
}

// validateConfig loads and validates a config file without starting any
// listener, for use as a CI / pre-deploy gate: `secmail validate-config -config
// config.yaml`. ${VAR} references are expanded from the environment exactly as
// at boot (a variable that is not set is an error), so the same environment must
// be present for the check to be faithful. Unknown keys are warned about.
func validateConfig(args []string) error {
	fs := flag.NewFlagSet("validate-config", flag.ExitOnError)
	cfgPath := fs.String("config", "config.yaml", "path to YAML config")
	fs.Parse(args)
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return fmt.Errorf("invalid config: %w", err)
	}
	for _, w := range cfg.Warnings {
		fmt.Fprintln(os.Stderr, "warning: "+w)
	}
	fmt.Printf("%s: OK\n", *cfgPath)
	return nil
}

func dkimKeygen(args []string) error {
	fs := flag.NewFlagSet("dkim-keygen", flag.ExitOnError)
	out := fs.String("out", "dkim.key", "private key output path")
	bits := fs.Int("bits", 2048, "RSA key size")
	selector := fs.String("selector", "secmail", "DKIM selector (for the printed DNS record)")
	domain := fs.String("domain", "example.com", "signing domain (for the printed DNS record)")
	fs.Parse(args)

	key, err := rsa.GenerateKey(rand.Reader, *bits)
	if err != nil {
		return err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	if err := os.WriteFile(*out, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		return err
	}
	pub, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return err
	}
	fmt.Printf("private key written to %s\n\nPublish this TXT record:\n%s._domainkey.%s. IN TXT \"v=DKIM1; k=rsa; p=%s\"\n",
		*out, *selector, *domain, base64.StdEncoding.EncodeToString(pub))
	return nil
}
