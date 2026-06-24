use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct FilePack {
    pub entries: Vec<FilePackEntry>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct FilePackEntry {
    pub relative_path: String,
    #[serde(default)]
    pub contents: Vec<u8>,
    #[serde(default)]
    pub deleted: bool,
}

impl FilePack {
    pub fn single_file(relative_path: String, contents: Vec<u8>) -> Self {
        Self {
            entries: vec![FilePackEntry {
                relative_path,
                contents,
                deleted: false,
            }],
        }
    }

    pub fn from_entries(entries: Vec<FilePackEntry>) -> Self {
        Self { entries }
    }
}
