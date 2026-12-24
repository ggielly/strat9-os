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

//! POSIX-style VFS path helpers used by the file manager and dialogs.

use alloc::{format, string::String, vec::Vec};

/// Normalizes a path to an absolute, canonical form.
///
/// Collapses repeated slashes, drops `.` segments, clamps `..` at the root,
/// and keeps a trailing slash only for the root (`/`).
pub fn normalize(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            name => parts.push(name),
        }
    }
    if parts.is_empty() {
        return String::from("/");
    }
    let mut out = String::new();
    for part in parts {
        out.push('/');
        out.push_str(part);
    }
    out
}

/// Joins a directory and a name, returning a normalized absolute path.
///
/// An absolute `name` replaces `dir`.
pub fn join(dir: &str, name: &str) -> String {
    if name.starts_with('/') {
        return normalize(name);
    }
    normalize(&format!("{}/{}", dir, name))
}

/// Parent directory of the normalized path, or `None` for the root.
pub fn parent(path: &str) -> Option<String> {
    let norm = normalize(path);
    if norm == "/" {
        return None;
    }
    match norm.rfind('/') {
        Some(0) | None => Some(String::from("/")),
        Some(i) => Some(String::from(&norm[..i])),
    }
}

/// Final path component without trailing slash trimming allocation.
///
/// Returns `""` for the root or empty path.
pub fn basename(path: &str) -> &str {
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() {
        return "";
    }
    match trimmed.rfind('/') {
        Some(i) => &trimmed[i + 1..],
        None => trimmed,
    }
}

/// Extension of the final component, without the dot, or `None`.
///
/// Dotfiles such as `.profile` and names ending in a dot have no extension.
pub fn extension(path: &str) -> Option<&str> {
    let name = basename(path);
    let dot = name.rfind('.')?;
    if dot == 0 || dot + 1 >= name.len() {
        return None;
    }
    Some(&name[dot + 1..])
}

fn strip_dot(ext: &str) -> &str {
    ext.strip_prefix('.').unwrap_or(ext)
}

/// Case-insensitive check for extensions opened as text.
pub fn is_text_extension(ext: &str) -> bool {
    const TEXT: &[&str] = &[
        "txt", "text", "md", "rs", "toml", "json", "conf", "cfg", "ini", "log", "csv", "tsv", "c",
        "h", "cpp", "hpp", "py", "sh", "xml", "yaml", "yml", "html", "htm", "css", "js", "lock",
        "list",
    ];
    let ext = strip_dot(ext);
    TEXT.iter().any(|known| ext.eq_ignore_ascii_case(known))
}

/// Case-insensitive check for image file extensions.
pub fn is_image_extension(ext: &str) -> bool {
    const IMAGES: &[&str] = &[
        "bmp", "ppm", "pgm", "pbm", "pnm", "png", "jpg", "jpeg", "gif", "webp", "ico", "tga",
    ];
    let ext = strip_dot(ext);
    IMAGES.iter().any(|known| ext.eq_ignore_ascii_case(known))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_paths() {
        assert_eq!(normalize(""), "/");
        assert_eq!(normalize("/"), "/");
        assert_eq!(normalize("///"), "/");
        assert_eq!(normalize("/a/b"), "/a/b");
        assert_eq!(normalize("/a//b///c"), "/a/b/c");
        assert_eq!(normalize("a/b/"), "/a/b");
        assert_eq!(normalize("/a/./b/."), "/a/b");
        assert_eq!(normalize("/a/b/../../c"), "/c");
        assert_eq!(normalize("/../.."), "/");
        assert_eq!(normalize("/a/../../../b"), "/b");
        assert_eq!(normalize("//ram//.trash//"), "/ram/.trash");
    }

    #[test]
    fn join_paths() {
        assert_eq!(join("/", "etc"), "/etc");
        assert_eq!(join("/srv", "vasistas"), "/srv/vasistas");
        assert_eq!(join("/a/b", "../c"), "/a/c");
        assert_eq!(join("/a", "/b/c"), "/b/c");
        assert_eq!(join("/a/", "b/"), "/a/b");
    }

    #[test]
    fn parent_paths() {
        assert_eq!(parent("/"), None);
        assert_eq!(parent(""), None);
        assert_eq!(parent("/a"), Some(String::from("/")));
        assert_eq!(parent("/a/b"), Some(String::from("/a")));
        assert_eq!(parent("/a/b/"), Some(String::from("/a")));
        assert_eq!(parent("/a/b/.."), Some(String::from("/")));
    }

    #[test]
    fn basename_and_extension() {
        assert_eq!(basename("/"), "");
        assert_eq!(basename("/a"), "a");
        assert_eq!(basename("/a/b.txt"), "b.txt");
        assert_eq!(basename("/a/b/"), "b");
        assert_eq!(basename("name"), "name");
        assert_eq!(extension("/a/b.txt"), Some("txt"));
        assert_eq!(extension("/a/archive.tar.gz"), Some("gz"));
        assert_eq!(extension("/a/.profile"), None);
        assert_eq!(extension("/a/name."), None);
        assert_eq!(extension("/a/b"), None);
    }

    #[test]
    fn extension_classes() {
        assert!(is_text_extension("txt"));
        assert!(is_text_extension("TXT"));
        assert!(is_text_extension("rs"));
        assert!(is_text_extension(".log"));
        assert!(!is_text_extension("png"));
        assert!(!is_text_extension("exe"));
        assert!(is_image_extension("bmp"));
        assert!(is_image_extension("PPM"));
        assert!(is_image_extension("png"));
        assert!(!is_image_extension("txt"));
        assert!(!is_image_extension(""));
    }
}
