use rustix::fs::{renameat_with, RenameFlags, CWD};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use tempfile::TempDir;
use thiserror::Error;
use walkdir::WalkDir;
use zip::ZipArchive;

#[derive(Debug, Error)]
pub enum Error {
    #[error("请选择一个 ZIP 压缩包或文件夹")]
    InvalidInput,
    #[error("没有找到 .xlog 文件")]
    NoLogs,
    #[error("ZIP 包含不安全的路径或符号链接")]
    UnsafeArchive,
    #[error("ZIP 解压后超过 8 GiB 或包含超过 10 万个条目")]
    TooLarge,
    #[error("已取消")]
    Cancelled,
    #[error("无法读取 ZIP：{0}")]
    Zip(#[from] zip::result::ZipError),
    #[error("无法读取目录：{0}")]
    Walk(#[from] walkdir::Error),
    #[error("文件操作失败：{0}")]
    Io(#[from] io::Error),
}

#[derive(Debug)]
pub struct Output {
    // Keep the directory alive for Finder and release it with the result.
    _workspace: TempDir,
    pub path: PathBuf,
    pub decoded: usize,
    pub issues: Vec<String>,
}

#[derive(Debug)]
pub struct Progress {
    pub done: usize,
    pub total: usize,
    pub name: String,
}

fn check(cancel: &AtomicBool) -> Result<(), Error> {
    if cancel.load(Ordering::Relaxed) {
        Err(Error::Cancelled)
    } else {
        Ok(())
    }
}

fn copy_tree(from: &Path, to: &Path, cancel: &AtomicBool) -> Result<(), Error> {
    // Never descend into our working copy if the input contains the system temp directory.
    if to.canonicalize()?.starts_with(from.canonicalize()?) {
        return Err(Error::InvalidInput);
    }
    for entry in WalkDir::new(from).min_depth(1).follow_links(false) {
        check(cancel)?;
        let entry = entry?;
        let relative = entry.path().strip_prefix(from).map_err(io::Error::other)?;
        let dest = to.join(relative);
        if entry.file_type().is_dir() {
            fs::create_dir(&dest)?;
        } else if entry.file_type().is_file() {
            let mut input = File::open(entry.path())?;
            io::copy(&mut input, &mut File::create_new(dest)?)?;
        }
    }
    Ok(())
}

fn extract(zip: &Path, to: &Path, cancel: &AtomicBool) -> Result<(), Error> {
    let mut archive = ZipArchive::new(File::open(zip)?)?;
    if archive.len() > 100_000 {
        return Err(Error::TooLarge);
    }
    let mut remaining = 8_u64 * 1024 * 1024 * 1024;
    for i in 0..archive.len() {
        check(cancel)?;
        let entry = archive.by_index(i)?;
        let relative = entry.enclosed_name().ok_or(Error::UnsafeArchive)?;
        if entry.is_symlink()
            || relative
                .components()
                .any(|p| p == std::path::Component::ParentDir)
        {
            return Err(Error::UnsafeArchive);
        }
        if relative.starts_with("__MACOSX") {
            continue;
        }
        let dest = to.join(relative);
        if entry.is_dir() {
            fs::create_dir_all(dest)?;
        } else {
            fs::create_dir_all(dest.parent().ok_or(Error::UnsafeArchive)?)?;
            if entry.size() > remaining {
                return Err(Error::TooLarge);
            }
            let mut file = File::create_new(dest)?;
            let written = io::copy(&mut entry.take(remaining + 1), &mut file)?;
            remaining = remaining.checked_sub(written).ok_or(Error::TooLarge)?;
        }
    }
    Ok(())
}

fn has_extension(path: &Path, ext: &str) -> bool {
    path.extension()
        .is_some_and(|value| value.eq_ignore_ascii_case(ext))
}

pub fn prepare(
    input: &Path,
    cancel: &AtomicBool,
    mut progress: impl FnMut(Progress),
) -> Result<Output, Error> {
    check(cancel)?;
    let folder = input.is_dir();
    if !folder && (!input.is_file() || !has_extension(input, "zip")) {
        return Err(Error::InvalidInput);
    }
    let base = if folder {
        input.file_name()
    } else {
        input.file_stem()
    }
    .ok_or(Error::InvalidInput)?;
    let workspace = tempfile::Builder::new().prefix("xloge-").tempdir()?;
    let root = workspace
        .path()
        .join(format!("{}_decoded", base.to_string_lossy()));
    fs::create_dir(&root)?;
    if folder {
        copy_tree(input, &root, cancel)?;
    } else {
        extract(input, &root, cancel)?;
    }
    let mut logs = Vec::new();
    for entry in WalkDir::new(&root) {
        check(cancel)?;
        let entry = entry?;
        if entry.file_type().is_file() && has_extension(entry.path(), "xlog") {
            logs.push(entry.into_path());
        }
    }
    if logs.is_empty() {
        return Err(Error::NoLogs);
    }
    let mut output = Output {
        _workspace: workspace,
        path: root,
        decoded: 0,
        issues: Vec::new(),
    };
    let total = logs.len();
    for (done, path) in logs.into_iter().enumerate() {
        check(cancel)?;
        let name = path
            .strip_prefix(&output.path)
            .map_err(io::Error::other)?
            .display()
            .to_string();
        progress(Progress {
            done,
            total,
            name: name.clone(),
        });
        match decode_copy(&path) {
            Ok(()) => output.decoded += 1,
            Err(reason) => output.issues.push(format!("{name} · {reason}")),
        }
    }
    check(cancel)?;
    Ok(output)
}

fn decode_copy(path: &Path) -> Result<(), String> {
    let data = fs::read(path).map_err(|e| e.to_string())?;
    let log = xloge::decode(&data).map_err(|e| e.to_string())?;
    let dest = path.with_extension("log");
    let mut file = File::create_new(&dest).map_err(|e| {
        if e.kind() == io::ErrorKind::AlreadyExists {
            "已有同名 .log，未覆盖".to_owned()
        } else {
            e.to_string()
        }
    })?;
    if let Err(error) = file.write_all(&log.bytes) {
        let _ = fs::remove_file(dest);
        return Err(error.to_string());
    }
    if log.recovered {
        return Err("部分记录损坏，已保留可读内容和原文件".to_owned());
    }
    fs::remove_file(path).map_err(|e| e.to_string())
}

impl Output {
    pub fn save(&self, dest: &Path, cancel: &AtomicBool) -> Result<(), Error> {
        let parent = dest.parent().ok_or(Error::InvalidInput)?;
        let staging = tempfile::Builder::new()
            .prefix(".xloge-")
            .tempdir_in(parent)?;
        copy_tree(&self.path, staging.path(), cancel)?;
        check(cancel)?;
        // Publish only a complete copy, without replacing an existing file or directory.
        renameat_with(CWD, staging.path(), CWD, dest, RenameFlags::NOREPLACE)
            .map_err(io::Error::from)?;
        let _ = staging.keep();
        Ok(())
    }
}
