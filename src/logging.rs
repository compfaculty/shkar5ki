use tracing_subscriber::EnvFilter;

pub fn init(quiet: bool) {
    if quiet {
        return;
    }
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("shkar5ki=info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .init();
}
