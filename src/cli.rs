
use clap::Parser;

#[derive(Debug, Clone, Parser)]
#[command(
    name = "joomscan-rust",
    version,
    about = "Joomla CMS vulnerability scanner — port of joomscan (Perl)"
)]
pub struct CliArgs {
    /// Target URL
    #[arg(short = 'u', long)]
    pub url: Option<String>,

    /// Username
    #[arg(short = 'u', long, name = "username")]
    pub username: Option<String>,

    /// Password
    #[arg(short = 'p', long)]
    pub password: Option<String>,

    /// Check all Joomla versions
    #[arg(long)]
    pub all_versions: bool,

    /// Specific version to check
    #[arg(long)]
    pub version: Option<String>,

    /// Output file
    #[arg(short = 'o', long)]
    pub output: Option<String>,

    /// JSON output
    #[arg(long)]
    pub json: bool,

    /// Verbose
    #[arg(short = 'v', long)]
    pub verbose: bool,

    /// Timeout in seconds
    #[arg(long, default_value_t = 10)]
    pub timeout: u64,

    /// User-Agent
    #[arg(short = 'a', long)]
    pub user_agent: Option<String>,

    /// Check for specific modules
    #[arg(short = 'm', long)]
    pub module: Option<String>,
}
