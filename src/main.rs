use clap::*;
use clap_num::maybe_hex;
use exhume_body::{credentials, Body};
use indicatif::{ProgressBar, ProgressStyle};
use log::{error, info, LevelFilter};
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::process::ExitCode;

const EXPORT_CHUNK: usize = 1024 * 1024;

fn process_file(mut body: Body, size: u64, offset: u64) -> Result<(), String> {
    body.print_info();
    if offset
        .checked_add(size)
        .is_none_or(|end| end > body.get_image_size())
    {
        return Err("requested range exceeds the logical image size".into());
    }
    body.seek(SeekFrom::Start(offset))
        .map_err(|e| format!("cannot seek: {e}"))?;
    let size = usize::try_from(size).map_err(|_| "requested size does not fit in memory")?;
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(size)
        .map_err(|e| format!("cannot allocate read buffer: {e}"))?;
    bytes.resize(size, 0);
    body.read_exact(&mut bytes)
        .map_err(|e| format!("cannot read evidence: {e}"))?;
    println!("{}", String::from_utf8_lossy(&bytes));
    Ok(())
}

fn export_to_raw(mut body: Body, output: &str) -> Result<(), String> {
    body.print_info();
    let total = body.get_image_size();
    body.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
    if output != "-" {
        for input in body.backing_paths()? {
            if Path::new(output).exists()
                && same_file::is_same_file(output, &input).map_err(|e| e.to_string())?
            {
                return Err("export destination is an evidence backing file".into());
            }
        }
    }
    let mut writer: Box<dyn Write> = if output == "-" {
        Box::new(io::stdout().lock())
    } else {
        Box::new(BufWriter::new(
            std::fs::File::create(output).map_err(|e| format!("cannot create output file: {e}"))?,
        ))
    };
    info!("Exporting {total} logical bytes to '{output}'");
    let bar = if output == "-" {
        ProgressBar::hidden()
    } else {
        let bar = ProgressBar::new(total);
        bar.set_style(ProgressStyle::with_template(
            "{spinner:.green} [{elapsed_precise}] [{wide_bar:.cyan/blue}] {bytes}/{total_bytes} ({bytes_per_sec}, eta {eta})"
        ).map_err(|e| e.to_string())?.progress_chars("=>-"));
        bar
    };
    let mut buffer = vec![0; EXPORT_CHUNK];
    let mut written = 0;
    while written < total {
        let count = (total - written).min(buffer.len() as u64) as usize;
        let read = body
            .read(&mut buffer[..count])
            .map_err(|e| format!("cannot read evidence: {e}"))?;
        if read == 0 {
            return Err(format!(
                "unexpected EOF after {written} of {total} logical bytes"
            ));
        }
        writer
            .write_all(&buffer[..read])
            .map_err(|e| format!("cannot write export: {e}"))?;
        written += read as u64;
        bar.set_position(written);
    }
    writer
        .flush()
        .map_err(|e| format!("cannot flush export: {e}"))?;
    bar.finish_with_message("done");
    info!("Export complete: {written} bytes written to '{output}'");
    Ok(())
}

fn command() -> Command {
    Command::new("exhume_body")
        .version(crate_version!())
        .author(crate_authors!())
        .about("Exhume a body of data from many file formats.")
        .arg(
            Arg::new("body")
                .short('b')
                .long("body")
                .required(true)
                .help("The path to the body to exhume."),
        )
        .arg(
            Arg::new("format")
                .short('f')
                .long("format")
                .default_value("auto")
                .value_parser([
                    "raw", "ewf", "vmdk", "aff", "aff4", "aff4l", "qcow2", "vhdx", "auto",
                ])
                .help("The input image format."),
        )
        .arg(
            Arg::new("size")
                .short('s')
                .long("size")
                .value_parser(maybe_hex::<u64>)
                .required_unless_present("export")
                .help("Number of logical bytes to read."),
        )
        .arg(
            Arg::new("offset")
                .short('o')
                .long("offset")
                .value_parser(maybe_hex::<u64>)
                .default_value("0")
                .help("Logical byte offset to read."),
        )
        .arg(
            Arg::new("export")
                .short('e')
                .long("export")
                .help("Export the logical image as raw/dd; '-' writes to stdout."),
        )
        .arg(
            Arg::new("log_level")
                .short('l')
                .long("log-level")
                .value_parser(["error", "warn", "info", "debug", "trace"])
                .default_value("info")
                .help("Set the log verbosity level."),
        )
        .arg(
            Arg::new("password_file")
                .long("password-file")
                .global(true)
                .value_name("PATH")
                .conflicts_with("password_stdin")
                .help("Read the image container password from a file; remove one trailing line ending."),
        )
        .arg(
            Arg::new("password_stdin")
                .long("password-stdin")
                .global(true)
                .action(ArgAction::SetTrue)
                .help("Read the image container password from stdin; remove one trailing line ending."),
        )
}

fn main() -> ExitCode {
    let matches = command().get_matches();
    let level = matches
        .get_one::<String>("log_level")
        .and_then(|s| s.parse::<LevelFilter>().ok())
        .unwrap_or(LevelFilter::Info);
    env_logger::Builder::new().filter_level(level).init();
    let input = matches.get_one::<String>("body").expect("required by clap");
    let format = matches
        .get_one::<String>("format")
        .expect("defaulted by clap");
    let result = credentials::open_body(
        input,
        format,
        matches
            .get_one::<String>("password_file")
            .map(String::as_str),
        matches.get_flag("password_stdin"),
    )
    .and_then(|body| {
        if let Some(output) = matches.get_one::<String>("export") {
            export_to_raw(body, output)
        } else {
            process_file(
                body,
                *matches.get_one::<u64>("size").expect("required by clap"),
                *matches.get_one::<u64>("offset").expect("defaulted by clap"),
            )
        }
    });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            error!("{message}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_sources_are_mutually_exclusive() {
        assert!(command()
            .try_get_matches_from([
                "exhume_body",
                "--body",
                "image.raw",
                "--size",
                "512",
                "--password-file",
                "password.txt",
                "--password-stdin",
            ])
            .is_err());
    }
}
