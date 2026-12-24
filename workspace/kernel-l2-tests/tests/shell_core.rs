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

//! Host tests for pure shell helpers and the quote-aware parser.
//!
//! The modules are included verbatim from the kernel tree; neither depends on
//! hardware-bound kernel code, so their edge cases run without booting the OS.

#![allow(dead_code)]

extern crate alloc;

#[path = "../../kernel/src/shell/pure.rs"]
mod pure;

#[path = "../../kernel/src/shell/parser.rs"]
mod parser;

#[test]
fn parser_preserves_quotes_and_rejects_unterminated_input() {
    let pipeline = parser::try_parse_pipeline("echo 'a; b' > out").unwrap().unwrap();
    assert_eq!(pipeline.stages.len(), 1);
    let stage = &pipeline.stages[0];
    let command = stage.command.resolve(|name| alloc::format!("${name}"));
    assert_eq!(command.name, "echo");
    assert_eq!(command.args, ["a; b"]);
    assert!(stage.stdout_redirect.is_some());
    assert!(parser::try_parse_pipeline("echo 'unterminated").is_err());
    assert!(parser::try_parse_pipeline("echo |").is_err());
}
