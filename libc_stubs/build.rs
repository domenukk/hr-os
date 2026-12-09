//! Locates system DejaVu TrueType fonts across Linux, macOS, and BSD distributions for
//! bare-metal embedding in `libc_stubs::file_io`.

use std::{env, path::PathBuf};

const ENV_FONT_DIR: &str = "HROS_FONT_DIR";

const REQUIRED_FONTS: [(&str, &str); 3] = [
    ("HROS_DEJAVU_SANS_TTF", "DejaVuSans.ttf"),
    ("HROS_DEJAVU_SERIF_TTF", "DejaVuSerif.ttf"),
    ("HROS_DEJAVU_MONO_TTF", "DejaVuSansMono.ttf"),
];

const SYSTEM_FONT_DIRS: [&str; 10] = [
    "/usr/share/fonts/truetype/dejavu",
    "/usr/share/fonts/dejavu-sans-fonts",
    "/usr/share/fonts/dejavu-serif-fonts",
    "/usr/share/fonts/dejavu-sans-mono-fonts",
    "/usr/share/fonts/dejavu",
    "/usr/share/fonts/TTF",
    "/usr/share/fonts/truetype",
    "/Library/Fonts",
    "/opt/homebrew/share/fonts",
    "/usr/local/share/fonts",
];

fn collect_search_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(custom) = env::var_os(ENV_FONT_DIR) {
        if !custom.is_empty() {
            dirs.push(PathBuf::from(custom));
        }
    }
    for sys_dir in SYSTEM_FONT_DIRS {
        dirs.push(PathBuf::from(sys_dir));
    }
    if let Some(home) = env::var_os("HOME") {
        if !home.is_empty() {
            let home_path = PathBuf::from(home);
            dirs.push(home_path.join("Library/Fonts"));
            dirs.push(home_path.join(".local/share/fonts"));
        }
    }
    dirs
}

fn find_font(file_name: &str, search_dirs: &[PathBuf]) -> Option<PathBuf> {
    for dir in search_dirs {
        let path = dir.join(file_name);
        if path.is_file() {
            return Some(path);
        }
    }
    None
}

fn main() {
    println!("cargo:rerun-if-env-changed={ENV_FONT_DIR}");
    let search_dirs = collect_search_dirs();

    for (env_var, file_name) in REQUIRED_FONTS {
        let Some(found) = find_font(file_name, &search_dirs) else {
            let searched: Vec<String> = search_dirs
                .iter()
                .map(|p| p.display().to_string())
                .collect();
            panic!(
                "Could not locate required font '{file_name}' (searched: {}). \
                 Install DejaVu fonts (e.g. `sudo apt-get install fonts-dejavu-core` on Debian/Ubuntu, \
                 `dejavu-sans-fonts dejavu-serif-fonts dejavu-sans-mono-fonts` on Fedora/RHEL, or \
                 `ttf-dejavu` on Arch/Alpine) or set `{ENV_FONT_DIR}=/path/to/dejavu/fonts`.",
                searched.join(", ")
            );
        };
        println!("cargo:rerun-if-changed={}", found.display());
        println!("cargo:rustc-env={env_var}={}", found.display());
    }
}
