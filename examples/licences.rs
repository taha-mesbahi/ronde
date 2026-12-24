//! Developer tool: gathers the licence of every library inside Ronde, as those licences ask.
//!
//!   cargo run --example licences             writes embedded/LIBRARIES.txt
//!   cargo run --example licences -- check    fails when that file is out of date
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::error::Error;
use std::fmt::Write;
use std::fs;
use std::path::Path;
use std::process::Command;

const OUTPUT: &str = "embedded/LIBRARIES.txt";
const TARGET: &str = "aarch64-apple-darwin";

const MIT: &str = "Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the \"Software\"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:\n\nThe above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.\n\nTHE SOFTWARE IS PROVIDED \"AS IS\", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.\n";
const BSD: &str = "Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:\n\n1. Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimer.\n\n2. Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following disclaimer in the documentation and/or other materials provided with the distribution.\n\n3. Neither the name of the copyright holder nor the names of its contributors may be used to endorse or promote products derived from this software without specific prior written permission.\n\nTHIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS \"AS IS\" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.\n";

fn text<'a>(package: &'a Value, key: &str) -> &'a str {
    package[key].as_str().unwrap_or_default()
}

fn list(value: &Value) -> impl Iterator<Item = &Value> {
    value.as_array().into_iter().flatten()
}

/// The licence files that come with a library.
fn files(folder: &Path) -> Result<Vec<String>, Box<dyn Error>> {
    const NAMES: [&str; 6] = ["LICENSE", "LICENCE", "COPYING", "COPYRIGHT", "NOTICE", "UNLICENSE"];
    let mut found = BTreeMap::new();
    for entry in fs::read_dir(folder)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().to_uppercase();
        if entry.file_type()?.is_file() && NAMES.iter().any(|start| name.starts_with(start)) {
            let content = String::from_utf8_lossy(&fs::read(entry.path())?).replace("\r\n", "\n");
            found.insert(name, content.trim().to_owned());
        }
    }
    Ok(found.into_values().collect())
}

/// Some libraries only name their licence. Its usual text is given then, with their authors.
fn usual(package: &Value) -> Result<String, Box<dyn Error>> {
    let licence = text(package, "license");
    let authors: Vec<&str> = list(&package["authors"]).filter_map(Value::as_str).collect();
    let owner = if authors.is_empty() {
        format!("the authors of {} ({})", text(package, "name"), text(package, "repository"))
    } else {
        authors.join(", ")
    };
    let body = if licence.contains("MIT") {
        MIT
    } else if licence.contains("BSD-3-Clause") {
        BSD
    } else if licence.contains("Apache-2.0") {
        return Ok(format!(
            "Copyright {owner}\n\nApache License, Version 2.0: its full text is elsewhere in this file."
        ));
    } else {
        return Err(format!("{}: no text for {licence}", text(package, "name")).into());
    };
    Ok(format!("Copyright {owner}\n\n{}", body.trim()))
}

/// Everything compiled into the program. Tools that only build it are left out.
fn inside(metadata: &Value) -> BTreeSet<&str> {
    let nodes: HashMap<&str, &Value> =
        list(&metadata["resolve"]["nodes"]).map(|node| (text(node, "id"), node)).collect();
    let mut inside = BTreeSet::new();
    let mut next = vec![text(&metadata["resolve"], "root")];
    while let Some(id) = next.pop() {
        if inside.insert(id) {
            let is_used = |link: &&Value| list(&link["dep_kinds"]).any(|kind| kind["kind"].is_null());
            next.extend(list(&nodes[id]["deps"]).filter(is_used).map(|link| text(link, "pkg")));
        }
    }
    inside.remove(text(&metadata["resolve"], "root"));
    inside
}

fn notices() -> Result<String, Box<dyn Error>> {
    let args = ["metadata", "--format-version", "1", "--locked", "--filter-platform", TARGET];
    let answer = Command::new(env!("CARGO")).args(args).output()?;
    let metadata: Value = serde_json::from_slice(&answer.stdout)?;
    let inside = inside(&metadata);
    let mut names = Vec::new();
    // The same text is printed once, under the names of all the libraries it covers.
    let mut texts: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for package in list(&metadata["packages"]).filter(|package| inside.contains(text(package, "id"))) {
        let name = format!("{} {}", text(package, "name"), text(package, "version"));
        let folder = Path::new(text(package, "manifest_path")).parent().ok_or("no folder")?;
        let mut found = files(folder)?;
        if found.is_empty() {
            found.push(usual(package)?);
        }
        for content in found {
            texts.entry(content).or_default().push(name.clone());
        }
        names.push(format!("{name}  {}  {}", text(package, "license"), text(package, "repository")));
    }
    names.sort();
    let mut output = format!(
        "Ronde is built with these {} free libraries. Thank you to their authors.\n\n{}\n",
        names.len(),
        names.join("\n")
    );
    let mut texts: Vec<(Vec<String>, String)> = texts.into_iter().map(|(content, names)| (names, content)).collect();
    texts.sort();
    for (names, content) in texts {
        write!(output, "\n{}\n{}\n\n{content}\n", "=".repeat(80), names.join(", "))?;
    }
    Ok(output)
}

fn main() -> Result<(), Box<dyn Error>> {
    let notices = notices()?;
    if std::env::args().nth(1).as_deref() == Some("check") {
        let is_current = fs::read_to_string(OUTPUT)? == notices;
        return if is_current { Ok(()) } else { Err("run: cargo run --example licences".into()) };
    }
    fs::write(OUTPUT, notices)?;
    println!("{OUTPUT}");
    Ok(())
}
