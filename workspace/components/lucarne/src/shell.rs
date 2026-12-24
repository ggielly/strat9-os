/*
 * This file is part of strat9-os.
 *
 * strat9-os is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * strat9-os is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with strat9-os. If not, see <https://www.gnu.org/licenses/>.
 *
 * Website: https://www.strat9-os.org
 * Repository: https://github.com/strat9-os/strat9-os
 *
 * Copyright (C) 2023-26 Guillaume Gielly
 */
//! Built-in local shell for the Lucarne terminal window.
//!
//! No PTY or external process is involved: commands run in-process through
//! the bounded [`crate::vfs`] wrappers. Input is line-edited here; output is
//! written through [`Sink`] (implemented for [`TerminalCore`] and test
//! buffers). Every buffer is bounded and malformed input never panics.

use alloc::{format, string::String, vec, vec::Vec};
use strat9_syscall::{call, data::TimeSpec, CLOCK_REALTIME};
use terminal_core::TerminalCore;

use crate::{path, vfs};

/// Maximum bytes accepted in the editable command line.
const MAX_LINE: usize = 512;
/// Maximum commands kept in history.
const HISTORY_MAX: usize = 32;
/// Maximum bytes printed by one `cat`.
const CAT_CAP: usize = 64 * 1024;
/// Maximum source file size accepted by `cp`.
const CP_CAP: usize = 256 * 1024;
/// Maximum entries visited by one recursive `rm -r`.
const RM_BUDGET: usize = 100_000;

/// File-type bits and values from the `stat` ABI.
const S_IFMT: u32 = 0o170000;
const S_IFDIR: u32 = 0o040000;
const S_IFLNK: u32 = 0o120000;

/// Root mount points probed by `df` and `mount`.
const ROOT_MOUNTS: [&str; 7] = ["/", "/ram", "/initfs", "/proc", "/dev", "/net", "/srv"];

/// Built-in command help table: `(command, usage - description)`.
const COMMAND_HELP: &[(&str, &str)] = &[
    ("append", "append <file> <text...> - append text to a file"),
    ("cat", "cat <file...> - print file contents"),
    ("cd", "cd [dir] - change directory (default /)"),
    ("clear", "clear - clear the screen and show the prompt"),
    ("cp", "cp <src> <dst> - copy a file"),
    ("date", "date - show the UTC date and time"),
    ("df", "df - list root mounts with capacity"),
    (
        "echo",
        "echo [-n] [text...] - print text followed by a newline",
    ),
    ("exit", "exit - explain how to leave the GUI terminal"),
    ("help", "help [cmd] - list commands or show one command"),
    ("history", "history - list recent commands"),
    ("ls", "ls [-l] [-a] [path...] - list directory entries"),
    ("mkdir", "mkdir [-p] <dir...> - create directories"),
    ("mount", "mount - list available root mounts"),
    ("mv", "mv <src> <dst> - rename a file or directory"),
    ("pid", "pid - show the terminal process id"),
    ("pwd", "pwd - print the working directory"),
    ("quit", "quit - explain how to leave the GUI terminal"),
    ("rm", "rm [-r] [-f] <path...> - remove files or directories"),
    ("rmdir", "rmdir <dir...> - remove empty directories"),
    ("stat", "stat <path...> - show file status"),
    ("touch", "touch <file...> - create files without truncating"),
    ("uname", "uname - show the system name"),
    ("write", "write <file> <text...> - write text to a file"),
];

/// Output destination for shell text.
pub trait Sink {
    /// Write raw bytes (UTF-8 text, ANSI sequences, or file contents).
    fn write(&mut self, bytes: &[u8]);
}

impl Sink for TerminalCore {
    fn write(&mut self, bytes: &[u8]) {
        let _ = self.process_bytes(bytes);
    }
}

impl Sink for Vec<u8> {
    fn write(&mut self, bytes: &[u8]) {
        self.extend_from_slice(bytes);
    }
}

/// Shell state: working directory, editable line, history, UTF-8 decoder.
pub struct Shell {
    cwd: String,
    line: String,
    history: Vec<String>,
    utf8_buf: [u8; 4],
    utf8_len: usize,
    utf8_need: usize,
}

impl Default for Shell {
    fn default() -> Self {
        Self::new()
    }
}

impl Shell {
    /// Create a fresh shell rooted at `/` with an empty line and history.
    pub fn new() -> Self {
        Self {
            cwd: String::from("/"),
            line: String::new(),
            history: Vec::new(),
            utf8_buf: [0; 4],
            utf8_len: 0,
            utf8_need: 0,
        }
    }

    /// Reset working directory, line, history and decoder state.
    pub fn reset(&mut self) {
        self.cwd.clear();
        self.cwd.push('/');
        self.line.clear();
        self.history.clear();
        self.utf8_len = 0;
        self.utf8_need = 0;
    }

    /// Current prompt string (`"<cwd> > "`).
    pub fn prompt(&self) -> String {
        format!("{} > ", self.cwd)
    }

    /// Write the prompt through `out`.
    pub fn print_prompt<S: Sink>(&self, out: &mut S) {
        let prompt = self.prompt();
        out.write(prompt.as_bytes());
    }

    /// Feed one batch of typed bytes. Returns true when anything changed.
    pub fn handle_bytes<S: Sink>(&mut self, out: &mut S, bytes: &[u8]) -> bool {
        let mut changed = false;
        for &byte in bytes {
            changed |= self.handle_byte(out, byte);
        }
        changed
    }

    fn handle_byte<S: Sink>(&mut self, out: &mut S, byte: u8) -> bool {
        if byte < 0x80 {
            if self.utf8_len != 0 {
                self.utf8_len = 0;
                self.utf8_need = 0;
            }
            return self.handle_ascii(out, byte);
        }
        self.push_utf8(out, byte)
    }

    fn handle_ascii<S: Sink>(&mut self, out: &mut S, byte: u8) -> bool {
        match byte {
            b'\n' | b'\r' => {
                self.enter(out);
                true
            }
            0x08 | 0x7f => {
                if self.line.pop().is_some() {
                    out.write(b"\x08");
                    true
                } else {
                    false
                }
            }
            0x03 => {
                self.line.clear();
                out.write(b"^C\n");
                self.print_prompt(out);
                true
            }
            0x0c => {
                out.write(b"\x1b[2J\x1b[H");
                self.print_prompt(out);
                out.write(self.line.as_bytes());
                true
            }
            0x20..=0x7e => {
                if self.line.len() >= MAX_LINE {
                    return false;
                }
                self.line.push(byte as char);
                out.write(&[byte]);
                true
            }
            _ => false,
        }
    }

    fn push_utf8<S: Sink>(&mut self, out: &mut S, byte: u8) -> bool {
        if self.utf8_len == 0 {
            let need = match byte {
                0xC2..=0xDF => 2,
                0xE0..=0xEF => 3,
                0xF0..=0xF4 => 4,
                _ => return false,
            };
            self.utf8_buf[0] = byte;
            self.utf8_len = 1;
            self.utf8_need = need;
            return true;
        }
        if byte & 0xC0 != 0x80 {
            self.utf8_len = 0;
            self.utf8_need = 0;
            return self.push_utf8(out, byte);
        }
        self.utf8_buf[self.utf8_len] = byte;
        self.utf8_len += 1;
        if self.utf8_len < self.utf8_need {
            return true;
        }
        let len = self.utf8_len;
        self.utf8_len = 0;
        self.utf8_need = 0;
        let Ok(text) = core::str::from_utf8(&self.utf8_buf[..len]) else {
            return false;
        };
        let Some(ch) = text.chars().next() else {
            return false;
        };
        if self.line.len() + ch.len_utf8() > MAX_LINE {
            return false;
        }
        self.line.push(ch);
        let mut buf = [0u8; 4];
        out.write(ch.encode_utf8(&mut buf).as_bytes());
        true
    }

    fn enter<S: Sink>(&mut self, out: &mut S) {
        out.write(b"\n");
        let line = core::mem::take(&mut self.line);
        let trimmed = line.trim();
        if !trimmed.is_empty() {
            if self.history.len() >= HISTORY_MAX {
                self.history.remove(0);
            }
            self.history.push(String::from(trimmed));
            self.execute(trimmed, out);
        }
        self.print_prompt(out);
    }

    /// Execute one command line (without the trailing newline).
    fn execute<S: Sink>(&mut self, line: &str, out: &mut S) {
        let words = match tokenize(line) {
            Ok(words) => words,
            Err(msg) => {
                emit(out, &format!("syntax error: {}\n", msg));
                return;
            }
        };
        let Some((cmd, args)) = words.split_first() else {
            return;
        };
        match cmd.as_str() {
            "help" => self.cmd_help(args, out),
            "clear" => out.write(b"\x1b[2J\x1b[H"),
            "echo" => cmd_echo(args, out),
            "pwd" => emit(out, &format!("{}\n", self.cwd)),
            "cd" => self.cmd_cd(args, out),
            "ls" => self.cmd_ls(args, out),
            "cat" => self.cmd_cat(args, out),
            "stat" => self.cmd_stat(args, out),
            "mkdir" => self.cmd_mkdir(args, out),
            "touch" => self.cmd_touch(args, out),
            "rm" => self.cmd_rm(args, out),
            "rmdir" => self.cmd_rmdir(args, out),
            "mv" => self.cmd_mv(args, out),
            "cp" => self.cmd_cp(args, out),
            "write" => self.cmd_write(args, false, out),
            "append" => self.cmd_write(args, true, out),
            "history" => self.cmd_history(out),
            "df" => self.cmd_df(out),
            "mount" => self.cmd_mount(out),
            "date" => self.cmd_date(out),
            "uname" => emit(out, &format!("Strat9 lucarne {}\n", arch_name())),
            "pid" => match call::getpid() {
                Ok(pid) => emit(out, &format!("pid: {}\n", pid)),
                Err(e) => emit(out, &format!("pid: {}\n", e)),
            },
            "exit" | "quit" => emit(
                out,
                "this terminal has no process to exit; close the Terminal window instead\n",
            ),
            _ => emit(out, "command not found (try 'help')\n"),
        }
    }

    fn resolve(&self, arg: &str) -> String {
        resolve_path(&self.cwd, arg)
    }

    fn cmd_help<S: Sink>(&self, args: &[String], out: &mut S) {
        if args.is_empty() {
            emit(
                out,
                "Local built-in shell commands (no external processes):\n",
            );
            for (_, line) in COMMAND_HELP {
                emit(out, "  ");
                emit(out, line);
                emit(out, "\n");
            }
            return;
        }
        match COMMAND_HELP.iter().find(|(name, _)| *name == args[0]) {
            Some((_, line)) => emit(out, &format!("{}\n", line)),
            None => emit(out, &format!("help: no such command: {}\n", args[0])),
        }
    }

    fn cmd_cd<S: Sink>(&mut self, args: &[String], out: &mut S) {
        if args.len() > 1 {
            emit(out, "usage: cd [dir]\n");
            return;
        }
        let target = cd_path(&self.cwd, args.first().map(String::as_str));
        match vfs::stat(&target) {
            Ok(st) if is_dir_mode(st.st_mode) => self.cwd = target,
            Ok(_) => emit(out, &format!("cd: {}: Not a directory\n", target)),
            Err(e) => emit(out, &format!("cd: {}: {}\n", target, e)),
        }
    }

    fn cmd_ls<S: Sink>(&self, args: &[String], out: &mut S) {
        let mut long = false;
        let mut all = false;
        let mut paths: Vec<&str> = Vec::new();
        let mut options = true;
        for arg in args {
            let a = arg.as_str();
            if options && a == "--" {
                options = false;
                continue;
            }
            if options && a.starts_with('-') && a.len() > 1 {
                if a[1..].chars().all(|c| matches!(c, 'l' | 'a')) {
                    for c in a[1..].chars() {
                        if c == 'l' {
                            long = true;
                        } else {
                            all = true;
                        }
                    }
                    continue;
                }
                emit(out, &format!("ls: invalid option: {}\n", a));
                return;
            }
            paths.push(a);
        }
        if paths.is_empty() {
            paths.push(".");
        }
        let many = paths.len() > 1;
        for p in paths {
            let abs = self.resolve(p);
            self.ls_one(&abs, long, all, many, out);
        }
    }

    fn ls_one<S: Sink>(&self, abs: &str, long: bool, all: bool, header: bool, out: &mut S) {
        let st = match vfs::stat(abs) {
            Ok(st) => st,
            Err(e) => {
                emit(out, &format!("ls: {}: {}\n", abs, e));
                return;
            }
        };
        if !is_dir_mode(st.st_mode) {
            if long {
                emit(
                    out,
                    &format!(
                        "{} {:>8} {}\n",
                        format_mode(st.st_mode),
                        st.st_size,
                        path::basename(abs)
                    ),
                );
            } else {
                emit(out, &format!("{}\n", path::basename(abs)));
            }
            return;
        }
        let entries = match vfs::read_dir(abs) {
            Ok(entries) => entries,
            Err(e) => {
                emit(out, &format!("ls: {}: {}\n", abs, e));
                return;
            }
        };
        if header {
            emit(out, &format!("{}:\n", abs));
        }
        for entry in entries {
            if !all && entry.name.starts_with('.') {
                continue;
            }
            let suffix = if entry.is_dir { "/" } else { "" };
            if long {
                let full = path::join(abs, &entry.name);
                let (mode, size) = match vfs::stat(&full) {
                    Ok(es) => (es.st_mode, es.st_size),
                    Err(_) if entry.is_dir => (S_IFDIR | 0o755, 0),
                    Err(_) => (0, 0),
                };
                emit(
                    out,
                    &format!(
                        "{} {:>8} {}{}\n",
                        format_mode(mode),
                        size,
                        entry.name,
                        suffix
                    ),
                );
            } else {
                emit(out, &format!("{}{}\n", entry.name, suffix));
            }
        }
    }

    fn cmd_cat<S: Sink>(&self, args: &[String], out: &mut S) {
        if args.is_empty() {
            emit(out, "usage: cat <file...>\n");
            return;
        }
        for arg in args {
            let target = self.resolve(arg);
            match vfs::read_file(&target, CAT_CAP + 1) {
                Ok(data) => {
                    let truncated = data.len() > CAT_CAP;
                    let shown = &data[..data.len().min(CAT_CAP)];
                    out.write(shown);
                    if shown.last().is_some_and(|&b| b != b'\n') {
                        out.write(b"\n");
                    }
                    if truncated {
                        emit(
                            out,
                            &format!("cat: {}: truncated at {} bytes\n", target, CAT_CAP),
                        );
                    }
                }
                Err(e) => emit(out, &format!("cat: {}: {}\n", target, e)),
            }
        }
    }

    fn cmd_stat<S: Sink>(&self, args: &[String], out: &mut S) {
        if args.is_empty() {
            emit(out, "usage: stat <path...>\n");
            return;
        }
        for arg in args {
            let target = self.resolve(arg);
            match vfs::stat(&target) {
                Ok(st) => emit(
                    out,
                    &format!(
                        "{}: {} size={} ino={} links={}\n",
                        target,
                        format_mode(st.st_mode),
                        st.st_size,
                        st.st_ino,
                        st.st_nlink
                    ),
                ),
                Err(e) => emit(out, &format!("stat: {}: {}\n", target, e)),
            }
        }
    }

    fn cmd_mkdir<S: Sink>(&self, args: &[String], out: &mut S) {
        let mut parents = false;
        let mut dirs: Vec<&str> = Vec::new();
        let mut options = true;
        for arg in args {
            let a = arg.as_str();
            if options && a == "--" {
                options = false;
                continue;
            }
            if options && a == "-p" {
                parents = true;
                continue;
            }
            if options && a.starts_with('-') && a.len() > 1 {
                emit(out, &format!("mkdir: invalid option: {}\n", a));
                return;
            }
            dirs.push(a);
        }
        if dirs.is_empty() {
            emit(out, "usage: mkdir [-p] <dir...>\n");
            return;
        }
        for d in dirs {
            let target = self.resolve(d);
            if parents {
                mkdir_parents(&target, out);
            } else if let Err(e) = vfs::mkdir(&target, vfs::default_dir_mode()) {
                emit(out, &format!("mkdir: {}: {}\n", target, e));
            }
        }
    }

    fn cmd_touch<S: Sink>(&self, args: &[String], out: &mut S) {
        if args.is_empty() {
            emit(out, "usage: touch <file...>\n");
            return;
        }
        for arg in args {
            let target = self.resolve(arg);
            if let Err(e) = vfs::touch(&target) {
                emit(out, &format!("touch: {}: {}\n", target, e));
            }
        }
    }

    fn cmd_rm<S: Sink>(&self, args: &[String], out: &mut S) {
        let mut recursive = false;
        let mut force = false;
        let mut paths: Vec<&str> = Vec::new();
        let mut options = true;
        for arg in args {
            let a = arg.as_str();
            if options && a == "--" {
                options = false;
                continue;
            }
            if options && a.starts_with('-') && a.len() > 1 {
                let mut valid = true;
                for c in a[1..].chars() {
                    match c {
                        'r' | 'R' => recursive = true,
                        'f' => force = true,
                        _ => {
                            valid = false;
                            break;
                        }
                    }
                }
                if !valid {
                    emit(out, &format!("rm: invalid option: {}\n", a));
                    return;
                }
                continue;
            }
            paths.push(a);
        }
        if paths.is_empty() {
            emit(out, "usage: rm [-r] [-f] <path...>\n");
            return;
        }
        for arg in paths {
            let target = self.resolve(arg);
            if target == "/" {
                emit(out, "rm: refusing to remove /\n");
                continue;
            }
            match vfs::stat(&target) {
                Ok(st) if is_dir_mode(st.st_mode) => {
                    if !recursive {
                        emit(out, &format!("rm: {}: Is a directory (use -r)\n", arg));
                    } else if let Err(msg) = remove_tree(&target, force) {
                        emit(out, &format!("rm: {}\n", msg));
                    }
                }
                Ok(_) => {
                    if let Err(e) = vfs::unlink(&target) {
                        if !(force && e == vfs::Error::NotFound) {
                            emit(out, &format!("rm: {}: {}\n", target, e));
                        }
                    }
                }
                Err(e) => {
                    if !(force && e == vfs::Error::NotFound) {
                        emit(out, &format!("rm: {}: {}\n", target, e));
                    }
                }
            }
        }
    }

    fn cmd_rmdir<S: Sink>(&self, args: &[String], out: &mut S) {
        if args.is_empty() {
            emit(out, "usage: rmdir <dir...>\n");
            return;
        }
        for arg in args {
            let target = self.resolve(arg);
            if target == "/" {
                emit(out, "rmdir: refusing to remove /\n");
                continue;
            }
            if let Err(e) = vfs::rmdir(&target) {
                emit(out, &format!("rmdir: {}: {}\n", target, e));
            }
        }
    }

    fn cmd_mv<S: Sink>(&self, args: &[String], out: &mut S) {
        if args.len() != 2 {
            emit(out, "usage: mv <src> <dst>\n");
            return;
        }
        let src = self.resolve(&args[0]);
        let dst = self.resolve(&args[1]);
        if let Err(e) = vfs::rename(&src, &dst) {
            emit(out, &format!("mv: {} -> {}: {}\n", src, dst, e));
        }
    }

    fn cmd_cp<S: Sink>(&self, args: &[String], out: &mut S) {
        if args.len() != 2 {
            emit(out, "usage: cp <src> <dst>\n");
            return;
        }
        let src = self.resolve(&args[0]);
        let mut dst = self.resolve(&args[1]);
        if vfs::is_dir(&dst) {
            dst = path::join(&dst, path::basename(&src));
        }
        match vfs::stat(&src) {
            Ok(st) if is_dir_mode(st.st_mode) => {
                emit(out, &format!("cp: {}: Is a directory\n", src));
                return;
            }
            Ok(_) => {}
            Err(e) => {
                emit(out, &format!("cp: {}: {}\n", src, e));
                return;
            }
        }
        let data = match vfs::read_file(&src, CP_CAP + 1) {
            Ok(data) => data,
            Err(e) => {
                emit(out, &format!("cp: {}: {}\n", src, e));
                return;
            }
        };
        if data.len() > CP_CAP {
            emit(
                out,
                &format!("cp: {}: file too large (max {} bytes)\n", src, CP_CAP),
            );
            return;
        }
        if let Err(e) = vfs::write_file(&dst, &data) {
            emit(out, &format!("cp: {}: {}\n", dst, e));
        }
    }

    fn cmd_write<S: Sink>(&self, args: &[String], append: bool, out: &mut S) {
        if args.len() < 2 {
            emit(
                out,
                if append {
                    "usage: append <file> <text...>\n"
                } else {
                    "usage: write <file> <text...>\n"
                },
            );
            return;
        }
        let target = self.resolve(&args[0]);
        let text = join_text(&args[1..]);
        let result = if append {
            vfs::append_file(&target, text.as_bytes())
        } else {
            vfs::write_file(&target, text.as_bytes())
        };
        if let Err(e) = result {
            emit(
                out,
                &format!(
                    "{}: {}: {}\n",
                    if append { "append" } else { "write" },
                    target,
                    e
                ),
            );
        }
    }

    fn cmd_history<S: Sink>(&self, out: &mut S) {
        for (i, cmd) in self.history.iter().enumerate() {
            emit(out, &format!("{:>4}  {}\n", i + 1, cmd));
        }
    }

    fn cmd_df<S: Sink>(&self, out: &mut S) {
        emit(out, "mount        total       used      avail\n");
        for mount in ROOT_MOUNTS {
            match vfs::statvfs(mount) {
                Some(st) => {
                    let block = st.f_frsize.max(st.f_bsize);
                    let total = st.f_blocks.saturating_mul(block);
                    let free = st.f_bfree.saturating_mul(block);
                    let avail = st.f_bavail.saturating_mul(block);
                    let used = total.saturating_sub(free);
                    emit(
                        out,
                        &format!("{:<10} {:>10} {:>10} {:>10}\n", mount, total, used, avail),
                    );
                }
                None => emit(out, &format!("{:<10} unavailable\n", mount)),
            }
        }
    }

    fn cmd_mount<S: Sink>(&self, out: &mut S) {
        for mount in ROOT_MOUNTS {
            if vfs::statvfs(mount).is_some() {
                emit(out, &format!("{} (strat9-vfs)\n", mount));
            }
        }
    }

    fn cmd_date<S: Sink>(&self, out: &mut S) {
        let mut ts = TimeSpec::zero();
        match call::clock_gettime(CLOCK_REALTIME, &mut ts) {
            Ok(_) => emit(out, &format!("{}\n", format_utc(ts.tv_sec))),
            Err(e) => emit(out, &format!("date: {}\n", e)),
        }
    }
}

fn emit<S: Sink>(out: &mut S, text: &str) {
    out.write(text.as_bytes());
}

fn is_dir_mode(mode: u32) -> bool {
    mode & S_IFMT == S_IFDIR
}

fn arch_name() -> &'static str {
    if cfg!(target_arch = "x86_64") {
        "x86_64"
    } else if cfg!(target_arch = "riscv64") {
        "riscv64"
    } else {
        "unknown"
    }
}

/// Render `st_mode` as a 10-character `ls -l` style mode string.
pub fn format_mode(mode: u32) -> String {
    let mut out = String::new();
    out.push(match mode & S_IFMT {
        S_IFDIR => 'd',
        S_IFLNK => 'l',
        _ => '-',
    });
    for shift in [6u32, 3, 0] {
        let bits = (mode >> shift) & 7;
        out.push(if bits & 4 != 0 { 'r' } else { '-' });
        out.push(if bits & 2 != 0 { 'w' } else { '-' });
        out.push(if bits & 1 != 0 { 'x' } else { '-' });
    }
    out
}

/// Resolve `arg` relative to `cwd` into a normalized absolute path.
pub fn resolve_path(cwd: &str, arg: &str) -> String {
    path::join(cwd, arg)
}

/// Candidate target path for `cd [dir]`; no arguments select `/`.
pub fn cd_path(cwd: &str, arg: Option<&str>) -> String {
    match arg {
        Some(dir) if !dir.is_empty() => path::join(cwd, dir),
        _ => String::from("/"),
    }
}

/// Split a command line into words with single/double quotes and backslash
/// escapes. Returns a static error message on malformed quoting.
pub fn tokenize(input: &str) -> Result<Vec<String>, &'static str> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut in_word = false;
    let mut chars = input.chars();
    while let Some(ch) = chars.next() {
        match ch {
            ' ' | '\t' => {
                if in_word {
                    words.push(core::mem::take(&mut current));
                    in_word = false;
                }
            }
            '\'' => {
                in_word = true;
                loop {
                    match chars.next() {
                        Some('\'') => break,
                        Some(c) => current.push(c),
                        None => return Err("unterminated quote"),
                    }
                }
            }
            '"' => {
                in_word = true;
                loop {
                    match chars.next() {
                        Some('"') => break,
                        Some('\\') => match chars.next() {
                            Some(c) => current.push(c),
                            None => return Err("trailing backslash"),
                        },
                        Some(c) => current.push(c),
                        None => return Err("unterminated quote"),
                    }
                }
            }
            '\\' => {
                in_word = true;
                match chars.next() {
                    Some(c) => current.push(c),
                    None => return Err("trailing backslash"),
                }
            }
            c => {
                in_word = true;
                current.push(c);
            }
        }
    }
    if in_word {
        words.push(current);
    }
    Ok(words)
}

fn cmd_echo<S: Sink>(args: &[String], out: &mut S) {
    let mut newline = true;
    let mut start = 0usize;
    if args.first().is_some_and(|a| a == "-n") {
        newline = false;
        start = 1;
    }
    let text = join_text(&args[start..]);
    emit(out, &text);
    if newline {
        emit(out, "\n");
    }
}

fn join_text(args: &[String]) -> String {
    let mut out = String::new();
    for (i, arg) in args.iter().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        out.push_str(arg);
    }
    out
}

fn mkdir_parents<S: Sink>(target: &str, out: &mut S) {
    let norm = path::normalize(target);
    let mut prefix = String::new();
    for part in norm.split('/').filter(|p| !p.is_empty()) {
        prefix.push('/');
        prefix.push_str(part);
        match vfs::mkdir(&prefix, vfs::default_dir_mode()) {
            Ok(()) => {}
            Err(vfs::Error::AlreadyExists) => {
                if !vfs::is_dir(&prefix) {
                    emit(out, &format!("mkdir: {}: File exists\n", prefix));
                    return;
                }
            }
            Err(e) => {
                emit(out, &format!("mkdir: {}: {}\n", prefix, e));
                return;
            }
        }
    }
}

/// Iteratively collect and remove a directory tree (post-order).
fn remove_tree(root: &str, force: bool) -> Result<(), String> {
    let mut stack: Vec<(String, bool)> = vec![(String::from(root), false)];
    let mut budget = RM_BUDGET;
    while let Some((current, leaving)) = stack.pop() {
        if budget == 0 {
            return Err(String::from("too many entries; removal stopped"));
        }
        budget -= 1;
        if leaving {
            if let Err(e) = vfs::rmdir(&current) {
                if !(force && e == vfs::Error::NotFound) {
                    return Err(format!("{}: {}", current, e));
                }
            }
            continue;
        }
        let st = match vfs::stat(&current) {
            Ok(st) => st,
            Err(e) => {
                if force && e == vfs::Error::NotFound {
                    continue;
                }
                return Err(format!("{}: {}", current, e));
            }
        };
        if is_dir_mode(st.st_mode) {
            let entries = match vfs::read_dir(&current) {
                Ok(entries) => entries,
                Err(e) => {
                    if force && e == vfs::Error::NotFound {
                        continue;
                    }
                    return Err(format!("{}: {}", current, e));
                }
            };
            stack.push((current.clone(), true));
            for entry in entries {
                stack.push((path::join(&current, &entry.name), false));
            }
        } else if let Err(e) = vfs::unlink(&current) {
            if !(force && e == vfs::Error::NotFound) {
                return Err(format!("{}: {}", current, e));
            }
        }
    }
    Ok(())
}

/// Format a UTC timestamp as `YYYY-MM-DD HH:MM:SS UTC`.
pub fn format_utc(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = sod / 3600;
    let minute = (sod % 3600) / 60;
    let second = sod % 60;
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02} UTC",
        year, month, day, hour, minute, second
    )
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if month <= 2 { year + 1 } else { year }, month, day)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(shell: &mut Shell, line: &str) -> String {
        let mut out = Vec::new();
        shell.execute(line, &mut out);
        String::from_utf8(out).expect("utf8 shell output")
    }

    #[test]
    fn tokenizer_quotes_and_escapes() {
        assert_eq!(
            tokenize("echo hello world").unwrap(),
            vec!["echo", "hello", "world"]
        );
        assert_eq!(
            tokenize("echo \"a b\" 'c d'").unwrap(),
            vec!["echo", "a b", "c d"]
        );
        assert_eq!(
            tokenize(r#"echo a\ b "x\"y" 'z'"#).unwrap(),
            vec!["echo", "a b", "x\"y", "z"]
        );
        assert_eq!(tokenize("echo \"\"").unwrap(), vec!["echo", ""]);
        assert_eq!(tokenize("   ").unwrap(), Vec::<String>::new());
        assert_eq!(tokenize("echo 'oops"), Err("unterminated quote"));
        assert_eq!(tokenize("echo \"oops"), Err("unterminated quote"));
        assert_eq!(tokenize("echo tail\\"), Err("trailing backslash"));
    }

    #[test]
    fn backspace_pops_one_utf8_scalar() {
        let mut shell = Shell::new();
        let mut out = Vec::new();
        shell.handle_bytes(&mut out, "é".as_bytes());
        assert_eq!(shell.line, "é");
        assert_eq!(out, "é".as_bytes());

        out.clear();
        assert!(shell.handle_bytes(&mut out, &[0x7f]));
        assert_eq!(shell.line, "");
        assert_eq!(out, vec![0x08]);

        // Split multi-byte input across chunks still decodes once.
        let mut split = Vec::new();
        shell.handle_bytes(&mut split, &[0xC3]);
        shell.handle_bytes(&mut split, &[0xA9]);
        assert_eq!(shell.line, "é");
    }

    #[test]
    fn line_length_is_bounded() {
        let mut shell = Shell::new();
        let mut out = Vec::new();
        let input = vec![b'a'; MAX_LINE + 16];
        shell.handle_bytes(&mut out, &input);
        assert_eq!(shell.line.len(), MAX_LINE);
    }

    #[test]
    fn enter_executes_and_reprompts() {
        let mut shell = Shell::new();
        let mut out = Vec::new();
        shell.handle_bytes(&mut out, b"pwd\r");
        let text = String::from_utf8(out).unwrap();
        assert_eq!(text, "pwd\n/\n/ > ");
        assert_eq!(shell.history, vec!["pwd"]);
        assert_eq!(shell.line, "");
    }

    #[test]
    fn help_lists_commands_and_one_command() {
        let mut shell = Shell::new();
        let listing = run(&mut shell, "help");
        for expected in ["help", "ls", "write", "rm", "df", "history"] {
            assert!(
                listing.contains(expected),
                "help listing missing {expected}: {listing}"
            );
        }
        let one = run(&mut shell, "help echo");
        assert!(one.contains("echo [-n]"));
        let missing = run(&mut shell, "help nope");
        assert!(missing.contains("help: no such command: nope"));
    }

    #[test]
    fn echo_supports_dash_n() {
        let mut shell = Shell::new();
        assert_eq!(run(&mut shell, "echo hello world"), "hello world\n");
        assert_eq!(run(&mut shell, "echo -n hi"), "hi");
        assert_eq!(run(&mut shell, "echo -n -n"), "-n");
        assert_eq!(run(&mut shell, "echo"), "\n");
        assert_eq!(run(&mut shell, "echo 'a b' c"), "a b c\n");
    }

    #[test]
    fn pwd_and_unknown_command() {
        let mut shell = Shell::new();
        assert_eq!(run(&mut shell, "pwd"), "/\n");
        shell.cwd = String::from("/srv");
        assert_eq!(run(&mut shell, "pwd"), "/srv\n");
        assert_eq!(
            run(&mut shell, "doesnotexist"),
            "command not found (try 'help')\n"
        );
        assert_eq!(
            run(&mut shell, "echo 'unterminated"),
            "syntax error: unterminated quote\n"
        );
    }

    #[test]
    fn paths_resolve_against_cwd_without_syscalls() {
        assert_eq!(resolve_path("/", "etc"), "/etc");
        assert_eq!(resolve_path("/a/b", "../c"), "/a/c");
        assert_eq!(resolve_path("/a/b", "/x"), "/x");
        assert_eq!(resolve_path("/a/b", "."), "/a/b");
        assert_eq!(cd_path("/a/b", Some("..")), "/a");
        assert_eq!(cd_path("/a", None), "/");
        assert_eq!(cd_path("/a/b", Some("")), "/");
        assert_eq!(cd_path("/a/b", Some("/ram")), "/ram");
    }

    #[test]
    fn ctrl_c_and_ctrl_l_edit_state() {
        let mut shell = Shell::new();
        let mut out = Vec::new();
        shell.handle_bytes(&mut out, b"abc");
        out.clear();
        assert!(shell.handle_bytes(&mut out, &[0x03]));
        assert_eq!(shell.line, "");
        assert_eq!(core::str::from_utf8(&out).unwrap(), "^C\n/ > ");

        out.clear();
        shell.handle_bytes(&mut out, &[0x0c]);
        assert_eq!(core::str::from_utf8(&out).unwrap(), "\x1b[2J\x1b[H/ > ");
        // Other controls are ignored.
        out.clear();
        assert!(!shell.handle_bytes(&mut out, &[0x01, 0x09]));
        assert!(out.is_empty());
    }

    #[test]
    fn prompt_and_reset() {
        let mut shell = Shell::new();
        shell.cwd = String::from("/srv");
        assert_eq!(shell.prompt(), "/srv > ");
        shell.reset();
        assert_eq!(shell.cwd, "/");
        assert_eq!(shell.prompt(), "/ > ");
        assert!(shell.history.is_empty());
        assert!(shell.line.is_empty());
    }

    #[test]
    fn mode_and_utc_formatting() {
        assert_eq!(format_mode(S_IFDIR | 0o755), "drwxr-xr-x");
        assert_eq!(format_mode(0o100644), "-rw-r--r--");
        assert_eq!(format_utc(0), "1970-01-01 00:00:00 UTC");
        assert_eq!(format_utc(1_700_000_000), "2023-11-14 22:13:20 UTC");
    }
}
