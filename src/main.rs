use clap::Parser;
use localorbit::cli::{Cli, Commands, handle_serve, handle_resolve, handle_config};

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Serve { bind, rule, upstream } => {
            handle_serve(&bind, &rule, upstream.as_deref())?;
        }
        Commands::Resolve { domain, rule, json } => {
            handle_resolve(&domain, &rule, json)?;
        }
        Commands::Config => {
            handle_config();
        }
    }

    Ok(())
}
