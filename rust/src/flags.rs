//! Command line flags as Go's `flag` package reads them: `-name value`,
//! `-name=value`, `--name`, up to the first argument that is not a flag. An
//! unknown flag or a bad value ends the program with status 2, `-h` with 0.

/// `is_bool` flags take a value only as `-name=value`.
pub struct Flag {
    pub name: &'static str,
    pub default: String,
    pub usage: &'static str,
    pub is_bool: bool,
}

impl Flag {
    pub fn new(name: &'static str, default: impl Into<String>, usage: &'static str) -> Self {
        Flag {
            name,
            default: default.into(),
            usage,
            is_bool: false,
        }
    }

    pub fn boolean(name: &'static str, usage: &'static str) -> Self {
        Flag {
            is_bool: true,
            ..Flag::new(name, "false", usage)
        }
    }
}

/// The values of all flags, in their order.
#[derive(Debug)]
pub struct Values(Vec<(&'static str, String)>);

impl Values {
    pub fn get(&self, name: &str) -> &str {
        let v = self.0.iter().find(|(n, _)| *n == name);
        v.map_or("", |(_, v)| v)
    }

    pub fn is_set(&self, name: &str) -> bool {
        self.get(name) == "true"
    }
}

/// Reads `args` (without the program's name), or exits. `program` is named in
/// the help.
pub fn parse(program: &str, args: &[String], flags: &[Flag]) -> Values {
    match read(args, flags) {
        Ok(v) => v,
        Err(None) => {
            eprint!("{}", help(program, flags));
            std::process::exit(0);
        }
        Err(Some(e)) => fail(program, flags, &e),
    }
}

/// Reports a bad value and exits.
pub fn fail(program: &str, flags: &[Flag], error: &str) -> ! {
    eprint!("{error}\n{}", help(program, flags));
    std::process::exit(2);
}

/// Err(None): help was asked for.
fn read(args: &[String], flags: &[Flag]) -> Result<Values, Option<String>> {
    let mut values: Vec<_> = flags.iter().map(|f| (f.name, f.default.clone())).collect();
    let mut args = args.iter();
    while let Some(a) = args.next() {
        let Some(name) = a.strip_prefix('-').filter(|n| !n.is_empty()) else {
            break;
        };
        let name = name.strip_prefix('-').unwrap_or(name);
        if name.is_empty() {
            break; // "--" ends the flags
        }
        if name.starts_with(['-', '=']) {
            return Err(Some(format!("bad flag syntax: {a}")));
        }
        let (name, mut value) = match name.split_once('=') {
            Some((n, v)) => (n, Some(v.to_string())),
            None => (name, None),
        };
        let Some(i) = flags.iter().position(|f| f.name == name) else {
            if matches!(name, "h" | "help") {
                return Err(None);
            }
            return Err(Some(format!("flag provided but not defined: -{name}")));
        };
        if flags[i].is_bool {
            let v = value.unwrap_or_else(|| "true".into());
            value = Some(match v.as_str() {
                "1" | "t" | "T" | "true" | "TRUE" | "True" => "true".into(),
                "0" | "f" | "F" | "false" | "FALSE" | "False" => "false".into(),
                _ => {
                    let e = format!("invalid boolean value {v:?} for -{name}: parse error");
                    return Err(Some(e));
                }
            });
        }
        match value.or_else(|| args.next().cloned()) {
            Some(v) => values[i].1 = v,
            None => return Err(Some(format!("flag needs an argument: -{name}"))),
        }
    }
    Ok(Values(values))
}

fn help(program: &str, flags: &[Flag]) -> String {
    let mut out = format!("Usage of {program}:\n");
    let mut sorted: Vec<&Flag> = flags.iter().collect();
    sorted.sort_by_key(|f| f.name);
    for f in sorted {
        let (kind, default) = match f.is_bool {
            true => ("", String::new()),
            false if f.default.is_empty() => (" string", String::new()),
            false => (" string", format!(" (default {:?})", f.default)),
        };
        out.push_str(&format!(
            "  -{}{kind}\n    \t{}{default}\n",
            f.name, f.usage
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_as_go_reads_them() {
        let flags = [
            Flag::new("config", "config.yaml", "path"),
            Flag::new("components", "all", "list"),
            Flag::boolean("v", "more"),
        ];
        let run = |args: &str| {
            let args: Vec<String> = args.split_whitespace().map(str::to_string).collect();
            read(&args, &flags)
        };
        for (args, config, v) in [
            ("", "config.yaml", false),
            ("-config a", "a", false),
            ("--config a", "a", false),
            ("-config=a=b", "a=b", false),
            ("--config=a -v", "a", true),
            ("-v -config a", "a", true),
            ("-v=false", "config.yaml", false),
            ("-config a rest -config b", "a", false),
            ("-- -config b", "config.yaml", false),
            ("- -config b", "config.yaml", false),
            ("-config a -config b", "b", false),
            ("-config -v", "-v", false),
        ] {
            let r = run(args).unwrap();
            assert_eq!((r.get("config"), r.is_set("v")), (config, v), "{args}");
        }
        for (args, want) in [
            ("-conf a", "flag provided but not defined: -conf"),
            ("-config", "flag needs an argument: -config"),
            (
                "-v=maybe",
                "invalid boolean value \"maybe\" for -v: parse error",
            ),
            ("---config a", "bad flag syntax: ---config"),
        ] {
            assert_eq!(run(args).unwrap_err().as_deref(), Some(want), "{args}");
        }
        assert!(run("-h").unwrap_err().is_none());
        assert!(run("--help").unwrap_err().is_none());
        assert_eq!(
            help("x", &flags[..1]),
            "Usage of x:\n  -config string\n    \tpath (default \"config.yaml\")\n"
        );
    }
}
