#![allow(clippy::collapsible_else_if)]

use chrono::NaiveDateTime;
use clap::Parser;
use glob::glob;
use regex::Regex;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use xloge::DecodeError;

// --- Log Processing Functions (Filter & Merge) ---

/// Represents a parsed log entry with timestamp
#[derive(Debug)]
struct LogEntry {
    timestamp: Option<NaiveDateTime>,
    content: String,
}

/// Parses timestamp from a log line
/// Format: [2026-01-17 +8.0 22:43:08.591]
fn parse_log_timestamp(line: &str) -> Option<NaiveDateTime> {
    lazy_static::lazy_static! {
        static ref RE: Regex = Regex::new(r"\[(\d{4}-\d{2}-\d{2}) \+[\d.]+ (\d{2}:\d{2}:\d{2}\.\d+)\]").unwrap();
    }

    RE.captures(line).and_then(|caps| {
        let date_str = caps.get(1)?.as_str();
        let time_str = caps.get(2)?.as_str();
        let datetime_str = format!("{} {}", date_str, time_str);
        NaiveDateTime::parse_from_str(&datetime_str, "%Y-%m-%d %H:%M:%S%.f").ok()
    })
}

/// Checks if a line starts a new log entry (has timestamp)
fn is_log_entry_start(line: &str) -> bool {
    lazy_static::lazy_static! {
        static ref RE: Regex = Regex::new(r"\[\d{4}-\d{2}-\d{2} \+[\d.]+ \d{2}:\d{2}:\d{2}\.\d+\]").unwrap();
    }
    RE.is_match(line)
}

/// Checks if a log entry should be filtered out based on tags
fn should_filter_entry(entry: &str, filter_tags: &[String]) -> bool {
    if filter_tags.is_empty() {
        return false;
    }

    // Get the first line to check for tags
    let first_line = entry.lines().next().unwrap_or("");
    filter_tags
        .iter()
        .any(|tag| first_line.contains(&format!("[{}]", tag)))
}

/// Processes a log file content and returns filtered entries
fn process_log_content(content: &str, filter_tags: &[String]) -> Vec<LogEntry> {
    let mut entries = Vec::new();
    let mut current_entry_lines: Vec<String> = Vec::new();
    let mut skip_current = false;

    for line in content.lines() {
        if is_log_entry_start(line) {
            // Save previous entry if exists and not filtered
            if !current_entry_lines.is_empty() && !skip_current {
                let entry_text = current_entry_lines.join("\n");
                let timestamp = parse_log_timestamp(&current_entry_lines[0]);
                entries.push(LogEntry {
                    timestamp,
                    content: entry_text,
                });
            }

            // Start new entry
            current_entry_lines.clear();
            skip_current = should_filter_entry(line, filter_tags);

            if !skip_current {
                current_entry_lines.push(line.to_string());
            }
        } else {
            // Continuation line
            if !skip_current && !current_entry_lines.is_empty() {
                current_entry_lines.push(line.to_string());
            }
        }
    }

    // Save last entry
    if !current_entry_lines.is_empty() && !skip_current {
        let entry_text = current_entry_lines.join("\n");
        let timestamp = parse_log_timestamp(&current_entry_lines[0]);
        entries.push(LogEntry {
            timestamp,
            content: entry_text,
        });
    }

    entries
}

/// Merges multiple log files by timestamp
fn merge_log_files(
    log_files: &[PathBuf],
    output_path: &Path,
    filter_tags: &[String],
) -> Result<(), Box<dyn std::error::Error>> {
    log::info!("Merging {} log files", log_files.len());

    let mut all_entries: Vec<LogEntry> = Vec::new();
    let mut entries_without_timestamp: Vec<String> = Vec::new();
    let mut filtered_count = 0;

    // Process each log file
    for log_file in log_files {
        log::info!("Reading {}", log_file.display());
        let content = fs::read_to_string(log_file)?;

        let entries = process_log_content(&content, filter_tags);

        // Count original entries for statistics
        let original_count = content.lines().filter(|l| is_log_entry_start(l)).count();
        filtered_count += original_count - entries.len();

        for entry in entries {
            if entry.timestamp.is_some() {
                all_entries.push(entry);
            } else {
                entries_without_timestamp.push(entry.content);
            }
        }
    }

    log::info!("Total entries with timestamps: {}", all_entries.len());
    log::info!(
        "Total entries without timestamps: {}",
        entries_without_timestamp.len()
    );
    log::info!("Filtered out entries: {}", filtered_count);
    log::info!("Sorting by timestamp...");

    // Sort by timestamp
    all_entries.sort_by(|a, b| match (a.timestamp, b.timestamp) {
        (Some(ta), Some(tb)) => ta.cmp(&tb),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => std::cmp::Ordering::Equal,
    });

    // Write output
    log::info!("Writing merged output to {}", output_path.display());
    let mut output_file = File::create(output_path)?;

    // Write entries without timestamps first
    for entry in &entries_without_timestamp {
        writeln!(output_file, "{}", entry)?;
    }

    // Write sorted entries
    for entry in &all_entries {
        writeln!(output_file, "{}", entry.content)?;
    }

    log::info!("Merge completed successfully!");
    Ok(())
}

/// Filters a single log file
fn filter_log_file(
    input_path: &Path,
    output_path: &Path,
    filter_tags: &[String],
) -> Result<(), Box<dyn std::error::Error>> {
    log::info!(
        "Filtering {} -> {}",
        input_path.display(),
        output_path.display()
    );

    let content = fs::read_to_string(input_path)?;
    let entries = process_log_content(&content, filter_tags);

    let original_count = content.lines().filter(|l| is_log_entry_start(l)).count();
    let filtered_count = original_count - entries.len();

    log::info!("Filtered out {} entries", filtered_count);

    let mut output_file = File::create(output_path)?;
    for entry in &entries {
        writeln!(output_file, "{}", entry.content)?;
    }

    log::info!("Filter completed successfully!");
    Ok(())
}

/// Parses a single xlog file, handles decoding loop and output writing.
fn parse_file(input_path: &Path, output_path: &Path) -> Result<(), DecodeError> {
    log::info!("Processing {}", input_path.display());
    let decoded = xloge::decode(&fs::read(input_path)?).inspect_err(|_| {
        // Preserve the CLI's empty output for unrecognized input.
        if let Err(error) = File::create(output_path) {
            log::error!("Failed to create {}: {error}", output_path.display());
        }
    })?;
    if let Some(parent) = output_path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(output_path, decoded.bytes)?;
    Ok(())
}

// --- Command Line Interface ---
#[derive(Parser, Debug)]
#[command(author, version, about = "Decodes XLog files (Rust Port)", long_about = None)]
struct Cli {
    #[arg()]
    input: Option<PathBuf>,
    #[arg()]
    output: Option<PathBuf>,

    /// Merge multiple log files by timestamp
    #[arg(short, long)]
    merge: bool,

    /// Filter out log entries containing these tags (comma-separated, e.g., "OfflineDownload,TLPlayerCore")
    #[arg(short, long, value_delimiter = ',')]
    filter_tags: Vec<String>,

    /// Clean (delete) original xlog files after successful decoding
    #[arg(short, long)]
    clean: bool,
}

// --- Main Execution & Argument Handling Helpers ---

/// Processes a single input file to the specified output file.
fn process_single_file(
    input: &Path,
    output: &Path,
    first_error: &mut Option<Box<dyn std::error::Error>>,
    clean: bool,
) {
    match parse_file(input, output) {
        Ok(_) => {
            if clean && input.extension().is_some_and(|e| e == "xlog") {
                log::info!("Cleaning up original xlog file: {}", input.display());
                if let Err(e) = fs::remove_file(input) {
                    log::error!("Failed to delete {}: {}", input.display(), e);
                    if first_error.is_none() {
                        *first_error =
                            Some(format!("Failed to delete {}: {}", input.display(), e).into());
                    }
                } else {
                    log::info!("Deleted: {}", input.display());
                }
            }
        }
        Err(e) => {
            log::error!("Failed processing {}: {}", input.display(), e);
            if first_error.is_none() {
                *first_error = Some(format!("Failed on {}: {}", input.display(), e).into());
            }
        }
    }
}

/// Processes all *.xlog files in a given directory.
fn process_directory(
    dir: &Path,
    first_error: &mut Option<Box<dyn std::error::Error>>,
    clean: bool,
) -> Result<bool, Box<dyn std::error::Error>> {
    let pattern = dir.join("*.xlog");
    let pattern_str = pattern.to_str().ok_or("Invalid directory path encoding")?;
    log::info!("Searching for files matching: {}", pattern_str);
    let mut found_files = false;

    for entry in glob(pattern_str)? {
        match entry {
            Ok(xlog_path) => {
                if xlog_path.is_file() {
                    found_files = true;
                    let mut log_path = xlog_path.clone();
                    log_path.set_extension("log");
                    log::debug!("Queueing {} -> {}", xlog_path.display(), log_path.display());
                    process_single_file(&xlog_path, &log_path, first_error, clean);
                }
            }
            Err(e) => {
                log::error!("Error accessing file during glob search: {}", e);
                if first_error.is_none() {
                    *first_error = Some(e.into());
                }
            }
        }
    }
    Ok(found_files)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    let cli = Cli::parse();
    let mut first_error: Option<Box<dyn std::error::Error>> = None;

    // Handle merge mode
    if cli.merge {
        let log_files = collect_log_files(&cli)?;

        if log_files.is_empty() {
            return Err("No .log files found to merge".into());
        }

        let output_path = cli
            .output
            .clone()
            .unwrap_or_else(|| PathBuf::from("merged.log"));

        if let Err(e) = merge_log_files(&log_files, &output_path, &cli.filter_tags) {
            log::error!("Merge failed: {}", e);
            return Err(e);
        }

        return Ok(());
    }

    // Handle filter-only mode (no merge, but has filter tags)
    if !cli.filter_tags.is_empty() {
        match (cli.input.as_ref(), cli.output.as_ref()) {
            (Some(input), Some(output)) => {
                if input.is_file() && input.extension().is_some_and(|e| e == "log") {
                    return filter_log_file(input, output, &cli.filter_tags);
                } else {
                    return Err("Filter mode requires a .log input file".into());
                }
            }
            (Some(input), None) => {
                if input.is_file() && input.extension().is_some_and(|e| e == "log") {
                    let mut output = input.clone();
                    let stem = output.file_stem().unwrap().to_str().unwrap();
                    output.set_file_name(format!("{}_filtered.log", stem));
                    return filter_log_file(input, &output, &cli.filter_tags);
                } else {
                    return Err("Filter mode requires a .log input file".into());
                }
            }
            _ => {
                return Err("Filter mode requires input file specification".into());
            }
        }
    }

    // Original xlog decoding logic
    match (cli.input.as_ref(), cli.output.as_ref()) {
        // Case 1: Input File and Output File
        (Some(input), Some(output)) => {
            if input.is_dir() {
                return Err("Input cannot be directory when output is specified.".into());
            }
            if output.is_dir() {
                return Err("Output path cannot be a directory.".into());
            }
            if let Some(parent) = output.parent() {
                fs::create_dir_all(parent)?;
            } // Ensure output dir exists
            process_single_file(input, output, &mut first_error, cli.clean);
        }
        // Case 2: Input (File or Dir), Default Output Name(s)
        (Some(input), None) => {
            if input.is_dir() {
                let found = process_directory(input, &mut first_error, cli.clean)?;
                if !found {
                    log::warn!("No *.xlog files found in directory: {}", input.display());
                }
            } else {
                // Input is file
                if !input.exists() {
                    return Err(format!("Input file not found: {}", input.display()).into());
                }
                let mut output = input.clone();
                output.set_extension("log");
                process_single_file(input, &output, &mut first_error, cli.clean);
            }
        }
        // Case 3: No Input (Current Dir), Default Output Names
        (None, None) => {
            let current_dir = std::env::current_dir()?;
            log::info!(
                "No input specified, searching current directory: {}",
                current_dir.display()
            );
            let found = process_directory(&current_dir, &mut first_error, cli.clean)?;
            if !found {
                log::warn!("No *.xlog files found in current directory.");
            }
        }
        // Case 4: No Input, Output Specified (Invalid)
        (None, Some(_)) => {
            return Err("Cannot specify output file without specifying input file.".into());
        }
    }

    // Return first error encountered, or Ok
    match first_error {
        Some(err) => {
            log::error!("Processing finished with errors.");
            Err(err)
        }
        None => {
            log::info!("Processing finished successfully.");
            Ok(())
        }
    }
}

/// Collects .log files for merging based on CLI arguments
fn collect_log_files(cli: &Cli) -> Result<Vec<PathBuf>, Box<dyn std::error::Error>> {
    let mut log_files = Vec::new();

    match cli.input.as_ref() {
        Some(input) => {
            if input.is_dir() {
                // Collect all .log files in directory
                let pattern = input.join("*.log");
                let pattern_str = pattern.to_str().ok_or("Invalid directory path")?;
                for path in (glob(pattern_str)?).flatten() {
                    if path.is_file() {
                        log_files.push(path);
                    }
                }
            } else if input.is_file() && input.extension().is_some_and(|e| e == "log") {
                log_files.push(input.clone());
            } else {
                return Err("Input must be a directory or .log file for merge mode".into());
            }
        }
        None => {
            // Use current directory
            let current_dir = std::env::current_dir()?;
            let pattern = current_dir.join("*.log");
            let pattern_str = pattern.to_str().ok_or("Invalid directory path")?;
            for path in (glob(pattern_str)?).flatten() {
                if path.is_file() {
                    log_files.push(path);
                }
            }
        }
    }

    log_files.sort();
    Ok(log_files)
}
