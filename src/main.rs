
use clap::Parser;
use joomscan_rust::cli::CliArgs;
use joomscan_rust::joomla_scan::JoomlaScanner;
use joomscan_rust::output::{format_json, format_plain};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = CliArgs::parse();
    
    let url = match &args.url {
        Some(u) => u.clone(),
        None => {
            println!("joomscan-rust: Joomla CMS vulnerability scanner");
            println!("Usage: joomscan-rust -u <url> [options]");
            return Ok(());
        }
    };
    
    if args.verbose {
        eprintln!("[*] Scanning: {}", url);
    }
    
    let scanner = JoomlaScanner::new(args.timeout, args.user_agent.as_deref());
    let result = scanner.scan(&url).await?;
    
    if args.json {
        println!("{}", format_json(&result));
    } else {
        println!("{}", format_plain(&result));
    }
    
    if let Some(ref file) = args.output {
        let output = if args.json {
            format_json(&result)
        } else {
            format_plain(&result)
        };
        std::fs::write(file, output + "\n")?;
        if args.verbose {
            eprintln!("[+] Results saved to {}", file);
        }
    }
    
    Ok(())
}
