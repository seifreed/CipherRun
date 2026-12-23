use super::{Command, CommandExit};
use crate::Result;
use crate::output::schema::CipherRunSchema;
use async_trait::async_trait;
use std::path::PathBuf;

pub struct SchemaCommand {
    output: Option<PathBuf>,
    overwrite: bool,
}

impl SchemaCommand {
    pub fn new(output: Option<PathBuf>, overwrite: bool) -> Self {
        Self { output, overwrite }
    }
}

#[async_trait]
impl Command for SchemaCommand {
    async fn execute(&self) -> Result<CommandExit> {
        let schema = serde_json::to_string_pretty(&CipherRunSchema::get_schema())?;
        let Some(path) = &self.output else {
            println!("{schema}");
            return Ok(CommandExit::success());
        };
        // Like every other output file, an existing one is replaced only on
        // request, and a write error names the file.
        if path.exists() && !self.overwrite {
            return Err(crate::TlsError::InvalidInput {
                message: format!(
                    "output file '{}' already exists; pass --overwrite to replace it",
                    path.display()
                ),
            });
        }
        std::fs::write(path, schema).map_err(|source| crate::TlsError::FileSystemError {
            path: path.display().to_string(),
            source,
        })?;
        Ok(CommandExit::success())
    }

    fn name(&self) -> &'static str {
        "SchemaCommand"
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[tokio::test]
    async fn exports_schema_to_file() {
        let directory = tempdir().expect("temporary directory should be created");
        let path = directory.path().join("scan-results.schema.json");

        SchemaCommand::new(Some(path.clone()), false)
            .execute()
            .await
            .expect("schema export should succeed");

        let value: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(path).expect("schema should exist"))
                .expect("schema should be valid JSON");
        assert_eq!(value["properties"]["schema_version"]["const"], "1.1");
        assert_eq!(value["title"], "CipherRun Scan Results");
    }

    #[tokio::test]
    async fn keeps_an_existing_file_unless_overwrite_is_given() {
        let directory = tempdir().expect("temporary directory should be created");
        let path = directory.path().join("schema.json");
        std::fs::write(&path, "keep").expect("file should be written");

        let error = SchemaCommand::new(Some(path.clone()), false)
            .execute()
            .await
            .expect_err("an existing file must not be replaced");
        assert!(
            matches!(&error, crate::TlsError::InvalidInput { message }
                if message.contains("already exists; pass --overwrite")),
            "{error}"
        );
        assert_eq!(std::fs::read_to_string(&path).expect("file"), "keep");

        SchemaCommand::new(Some(path.clone()), true)
            .execute()
            .await
            .expect("--overwrite replaces the file");
        assert!(
            std::fs::read_to_string(&path)
                .expect("file")
                .contains("$schema")
        );
    }

    #[tokio::test]
    async fn write_errors_name_the_file() {
        let directory = tempdir().expect("temporary directory should be created");
        let path = directory.path().join("missing").join("schema.json");

        let error = SchemaCommand::new(Some(path.clone()), false)
            .execute()
            .await
            .expect_err("a missing directory cannot be written");
        assert!(
            error.to_string().contains(&path.display().to_string()),
            "{error}"
        );
    }

    #[tokio::test]
    async fn prints_schema_without_output_file() {
        SchemaCommand::new(None, false)
            .execute()
            .await
            .expect("schema should print");
    }
}
