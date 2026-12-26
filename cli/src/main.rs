use clap::{Parser, Subcommand};

mod audit;
mod governance;
mod init;
mod mvpc_bridge;
mod preflight;
mod run;
mod server;

#[derive(Parser)]
#[command(name = "selin")]
#[command(version)]
#[command(
    about = "SELIN (ARCHON) — Sovereign Encrypted Localized Identity Node",
    long_about = None
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Initialize local RIYU identity basepoint
    Init {
        /// Do not prompt. Directives come from --directives, --directives-file or piped stdin
        /// (default: sovereignty,verifiable-accuracy,anti-drift); the passphrase must be in
        /// SELIN_DB_PASSPHRASE. Init is also non-interactive when stdin is not a terminal.
        #[arg(long)]
        non_interactive: bool,
        /// Governing directives (comma-separated)
        #[arg(long, conflicts_with = "directives_file")]
        directives: Option<String>,
        /// File containing the governing directives
        #[arg(long)]
        directives_file: Option<std::path::PathBuf>,
        /// Model endpoint (default: http://localhost:11434)
        #[arg(long)]
        endpoint: Option<String>,
    },
    /// Probe the configured model endpoint
    Preflight,
    /// Govern a single prompt through ADCCL
    Run { prompt: String },
    /// Render proof trace for an ADCCL run by run_id, or verify the whole receipt chain
    Audit {
        /// Run id to render
        run_id: Option<String>,
        /// Recompute every receipt's chain hash; exit non-zero on any broken, edited or deleted row
        #[arg(long)]
        verify_chain: bool,
    },
    /// Start the ARCHON HTTP governance server
    Serve {
        /// Port to listen on
        #[arg(long, default_value_t = 8080)]
        port: u16,
        /// Bind address (default 127.0.0.1 local-first; use 0.0.0.0 only knowingly)
        #[arg(long, default_value = "127.0.0.1")]
        bind: String,
        /// Optional API Key for HTTP authentication (defaults to ARCHON_API_KEY env)
        #[arg(long)]
        api_key: Option<String>,
    },
    /// Mechanically audit a formal/claim artifact via local MVPC-X (no network)
    #[command(name = "verify-artifact")]
    VerifyArtifact {
        /// Path to .lean / .v / .thy / .py / claim package
        path: String,
        /// MVPC policy: permissive | default | strict
        #[arg(long, default_value = "default")]
        policy: String,
        /// Forward MVPC JSON to stdout
        #[arg(long)]
        json: bool,
        /// Optional ADCCL run_id for local correlation sidecar only
        #[arg(long)]
        run_id: Option<String>,
    },
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();

    match cli.command {
        Commands::Init {
            non_interactive,
            directives,
            directives_file,
            endpoint,
        } => {
            init::execute_init(init::InitOptions {
                non_interactive,
                directives,
                directives_file,
                endpoint,
            })
            .await
        }
        Commands::Preflight => preflight::execute_preflight().await,
        Commands::Run { prompt } => run::execute_run(&prompt).await,
        Commands::Audit {
            run_id,
            verify_chain,
        } => {
            if verify_chain {
                std::process::exit(audit::execute_verify_chain());
            }
            match run_id {
                Some(id) => audit::execute_audit(&id),
                None => {
                    eprintln!("usage: selin audit <RUN_ID> | selin audit --verify-chain");
                    std::process::exit(2);
                }
            }
        }
        Commands::Serve {
            port,
            bind,
            api_key,
        } => server::serve_bind(&bind, port, api_key).await,
        Commands::VerifyArtifact {
            path,
            policy,
            json,
            run_id,
        } => mvpc_bridge::verify_artifact_cli(&path, &policy, json, run_id.as_deref()),
    }
}
