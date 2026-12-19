/// One pre-decoded RGBA8888 image.
pub struct Icon {
    pub name: &'static str,
    pub width: u16,
    pub height: u16,
    pub data: &'static [u8],
}

pub static DESKTOP_ICONS: &[Icon] = &[
    Icon {
        name: "Home",
        width: 32,
        height: 32,
        data: include_bytes!("../assets/cde/icons/home.rgba"),
    },
    Icon {
        name: "Terminal",
        width: 32,
        height: 32,
        data: include_bytes!("../assets/cde/icons/terminal.rgba"),
    },
    Icon {
        name: "Files",
        width: 32,
        height: 32,
        data: include_bytes!("../assets/cde/icons/files.rgba"),
    },
    Icon {
        name: "Mail",
        width: 32,
        height: 32,
        data: include_bytes!("../assets/cde/icons/mail.rgba"),
    },
    Icon {
        name: "Calendar",
        width: 32,
        height: 32,
        data: include_bytes!("../assets/cde/icons/calendar.rgba"),
    },
    Icon {
        name: "Calculator",
        width: 32,
        height: 32,
        data: include_bytes!("../assets/cde/icons/calculator.rgba"),
    },
    Icon {
        name: "Paint",
        width: 32,
        height: 32,
        data: include_bytes!("../assets/cde/icons/paint.rgba"),
    },
    Icon {
        name: "Help",
        width: 32,
        height: 32,
        data: include_bytes!("../assets/cde/icons/help.rgba"),
    },
    Icon {
        name: "Printer",
        width: 32,
        height: 32,
        data: include_bytes!("../assets/cde/icons/printer.rgba"),
    },
    Icon {
        name: "Trash",
        width: 32,
        height: 32,
        data: include_bytes!("../assets/cde/icons/trash.rgba"),
    },
    Icon {
        name: "Style",
        width: 32,
        height: 32,
        data: include_bytes!("../assets/cde/icons/style.rgba"),
    },
    Icon {
        name: "Applications",
        width: 32,
        height: 32,
        data: include_bytes!("../assets/cde/icons/apps.rgba"),
    },
];

pub static FRONT_PANEL_ICONS: &[Icon] = &[
    Icon {
        name: "Terminal",
        width: 32,
        height: 32,
        data: include_bytes!("../assets/cde/icons/fp_term.rgba"),
    },
    Icon {
        name: "Apps",
        width: 32,
        height: 32,
        data: include_bytes!("../assets/cde/icons/fp_apps.rgba"),
    },
    Icon {
        name: "Print",
        width: 32,
        height: 32,
        data: include_bytes!("../assets/cde/icons/fp_print.rgba"),
    },
    Icon {
        name: "Style",
        width: 32,
        height: 32,
        data: include_bytes!("../assets/cde/icons/fp_style.rgba"),
    },
    Icon {
        name: "Home",
        width: 32,
        height: 32,
        data: include_bytes!("../assets/cde/icons/fp_home.rgba"),
    },
    Icon {
        name: "Help",
        width: 32,
        height: 32,
        data: include_bytes!("../assets/cde/icons/fp_help.rgba"),
    },
    Icon {
        name: "Clock",
        width: 32,
        height: 32,
        data: include_bytes!("../assets/cde/icons/fp_clock.rgba"),
    },
];

pub static BACKDROP: Icon = Icon {
    name: "CobbleRound",
    width: 241,
    height: 162,
    data: include_bytes!("../assets/cde/backdrop/cobble.rgba"),
};

/// 16x16 cursor styles: 0 transparent, 1 black, 2 white outline.
pub static CURSOR_LEFT_PTR: &[u8; 256] = include_bytes!("../assets/cde/cursor/left_ptr.bin");
