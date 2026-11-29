use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{self, Read},
    path::{Component, Path, PathBuf},
};

use howl_envelope::Id;
use rustix::fs::{Mode, OFlags, open, openat};

use crate::project::Project;

const ATTACHMENTS: &str = "\n\n---\n\nAttached skill instructions\n\n";
const HEADING: &str = "### $";

#[derive(Default)]
pub(super) struct Skills(BTreeMap<String, PathBuf>);

impl Skills {
    pub(super) fn personal() -> Self {
        std::env::home_dir().map_or_else(Self::default, |home| Self::load(&home, true))
    }

    pub(super) fn project(root: &Path) -> Self {
        Self::load(root, false)
    }

    fn load(root: &Path, personal: bool) -> Self {
        let Ok(root) = root.canonicalize() else {
            return Self::default();
        };
        let folder = root.join(".agents/skills");
        if !personal && folder.canonicalize().as_ref().ok() != Some(&folder) {
            return Self::default();
        }
        let mut skills = BTreeMap::new();
        for item in fs::read_dir(&folder).into_iter().flatten().flatten() {
            let Ok(name) = item.file_name().into_string() else {
                continue;
            };
            if !valid_name(&name) {
                continue;
            }
            let path = item.path().join("SKILL.md");
            let Ok(file) = path.canonicalize() else {
                continue;
            };
            if (personal || file == path)
                && file.file_name().is_some_and(|name| name == "SKILL.md")
                && file.metadata().is_ok_and(|metadata| metadata.is_file())
            {
                skills.insert(name, file);
            }
        }
        Self(skills)
    }

    pub(super) fn names(&self) -> impl Iterator<Item = &str> {
        self.0.keys().map(String::as_str)
    }
}

pub(super) fn for_channel(state: &Path, channel: Id) -> (Option<Project>, Skills) {
    let project = Project::load(state, channel).ok();
    let root = project
        .as_ref()
        .map(|project| project.root.clone())
        .or_else(|| std::env::current_dir().ok());
    let skills = root.as_deref().map(Skills::project).unwrap_or_default();
    (project, skills)
}

pub(super) fn attach(state: &Path, channel: Id, text: String, limit: usize) -> io::Result<String> {
    if mentions(&text).next().is_none() {
        return Ok(text);
    }
    let (_, project) = for_channel(state, channel);
    let personal = Skills::personal();
    attach_from(&project, &personal, text, limit)
}

fn attach_from(
    project: &Skills,
    personal: &Skills,
    text: String,
    limit: usize,
) -> io::Result<String> {
    let mut attached = BTreeSet::new();
    let mut appendix = String::new();
    for name in mentions(&text).filter(|name| attached.insert(*name)) {
        let Some(file) = project.0.get(name).or_else(|| personal.0.get(name)) else {
            continue;
        };
        if appendix.is_empty() {
            appendix.push_str(ATTACHMENTS);
        }
        appendix.push_str(&format!("{HEADING}{name}\n\n"));
        let remaining = limit.saturating_sub(text.len() + appendix.len() + 2);
        let instructions = read_skill(file, remaining)
            .map_err(|error| io::Error::new(error.kind(), format!("Skill ${name}: {error}")))?;
        appendix.push_str(instructions.trim_end());
        appendix.push_str("\n\n");
    }
    if appendix.is_empty() {
        Ok(text)
    } else {
        Ok(text + appendix.trim_end())
    }
}

fn read_skill(path: &Path, limit: usize) -> io::Result<String> {
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let directory = flags | OFlags::DIRECTORY;
    let mut parent = open("/", directory, Mode::empty())?;
    if let Some(path) = path.parent() {
        for component in path.components() {
            if let Component::Normal(name) = component {
                parent = openat(&parent, name, directory, Mode::empty())?;
            }
        }
    }
    let file = File::from(openat(
        &parent,
        "SKILL.md",
        flags | OFlags::NONBLOCK,
        Mode::empty(),
    )?);
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected a regular SKILL.md",
        ));
    }
    let mut bytes = Vec::new();
    file.take((limit + 1) as u64).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "instructions exceed the message size limit",
        ));
    }
    let text = String::from_utf8(bytes)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    if text.trim().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "SKILL.md is empty",
        ));
    }
    Ok(text)
}

pub(super) fn preview(text: &str) -> &str {
    let Some((message, appendix)) = text.split_once(ATTACHMENTS) else {
        return text;
    };
    let name = appendix
        .lines()
        .next()
        .and_then(|line| line.strip_prefix(HEADING));
    if mentions(message).any(|mention| Some(mention) == name) {
        message
    } else {
        text
    }
}

fn mentions(text: &str) -> impl Iterator<Item = &str> {
    text.split_whitespace()
        .filter_map(|token| token.strip_prefix('$'))
        .filter(|name| valid_name(name))
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

pub(super) fn prefix(draft: &str) -> Option<&str> {
    let token = draft.rsplit(char::is_whitespace).next()?;
    let prefix = token.strip_prefix('$')?;
    (prefix.is_empty() || valid_name(prefix)).then_some(prefix)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;

    fn skill(root: &Path, name: &str, instructions: &str) -> PathBuf {
        let directory = root.join(".agents/skills").join(name);
        fs::create_dir_all(&directory).unwrap();
        fs::write(directory.join("SKILL.md"), instructions).unwrap();
        directory
    }

    #[test]
    fn project_skill_overrides_personal_skill_and_instructions_are_attached_once() {
        let home = tempfile::tempdir().unwrap();
        let project = tempfile::tempdir().unwrap();
        skill(home.path(), "review", "Personal instructions");
        skill(home.path(), "release", "Release instructions");
        skill(project.path(), "review", "Project instructions");
        let draft = ":ask @claude Apply $review then $release and $review";
        let home = Skills::load(home.path(), true);
        let project = Skills::project(project.path());
        let sent = attach_from(&project, &home, draft.into(), 4096).unwrap();
        assert_eq!(preview(&sent), draft);
        assert_eq!(sent.matches("Project instructions").count(), 1);
        assert!(sent.contains("Release instructions"));
        assert!(!sent.contains("Personal instructions"));
        assert!(attach_from(&project, &home, draft.into(), 60).is_err());
        assert_eq!(
            attach_from(&project, &home, "Run echo $unknown".into(), 4096).unwrap(),
            "Run echo $unknown"
        );
    }

    #[test]
    fn personal_symlinks_are_discovered_and_project_symlinks_are_excluded() {
        let library = tempfile::tempdir().unwrap();
        let root = tempfile::tempdir().unwrap();
        let installed = skill(library.path(), "verify", "Installed instructions");
        let catalog = root.path().join(".agents/skills");
        fs::create_dir_all(&catalog).unwrap();
        symlink(installed, catalog.join("verify")).unwrap();
        assert_eq!(
            Skills::load(root.path(), true).names().collect::<Vec<_>>(),
            ["verify"]
        );
        assert!(Skills::project(root.path()).names().next().is_none());
        let project_file = skill(root.path(), "review", "Project instructions");
        let project = Skills::project(root.path());
        fs::remove_dir_all(project_file).unwrap();
        symlink(
            library.path().join(".agents/skills/verify"),
            catalog.join("review"),
        )
        .unwrap();
        assert!(attach_from(&project, &Skills::default(), "$review".into(), 4096).is_err());
    }
}
