use clap::Parser;
use std::io::Read;
#[derive(Parser)]
#[command(version,about,group(clap::ArgGroup::new("mode").required(true).args(["gui","file","stdin"]))) ]
struct Args {
    #[arg(long)]
    gui: bool,
    #[arg(long)]
    file: Option<std::path::PathBuf>,
    #[arg(long)]
    stdin: bool,
    #[arg(long)]
    json: bool,
}
fn main() {
    let a = Args::parse();
    if a.gui {
        #[cfg(feature = "gui")]
        {
            if let Err(e) = gui::launch() {
                eprintln!("GUI unavailable: {e}");
                std::process::exit(2);
            }
            return;
        }
        #[cfg(not(feature = "gui"))]
        {
            eprintln!("GUI disabled");
            std::process::exit(2);
        }
    }
    let input = if a.stdin {
        let mut b = Vec::new();
        match std::io::stdin()
            .take((safepaste::MAX_BYTES + 1) as u64)
            .read_to_end(&mut b)
        {
            Ok(_) => safepaste::decode(b),
            Err(_) => Err("Unable to read input".into()),
        }
    } else {
        safepaste::read_text(&a.file.unwrap())
    };
    let r = match input.and_then(|s| safepaste::analyze(&s)) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(2);
        }
    };
    if a.json {
        println!("{}", serde_json::to_string_pretty(&r).unwrap())
    } else {
        println!(
            "{} warning(s), {} line(s), {} omitted",
            r["warning_count"], r["line_count"], r["omitted_warnings"]
        );
        for f in r["findings"].as_array().unwrap() {
            println!(
                "Line {} | {} | {} | {}",
                f["line"],
                f["severity"].as_str().unwrap(),
                f["category"].as_str().unwrap(),
                f["explanation"].as_str().unwrap()
            );
        }
        println!("{}", r["notice"].as_str().unwrap());
    }
    std::process::exit(i32::from(r["warning_count"].as_u64().unwrap() > 0));
}
#[cfg(feature = "gui")]
mod gui;
