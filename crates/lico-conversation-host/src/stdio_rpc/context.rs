use super::*;
use crate::ports::HostCliOutcome;

pub fn execute_rpc_cli(
    args: Vec<String>,
    portable_data_dir: Option<PathBuf>,
) -> Result<HostCliOutcome> {
    let _portable_data_dir = PortableDataDirOverrideGuard::set(portable_data_dir);
    let bridge = crate::ports::cli_bridge()?;
    let args = bridge.normalize_args(args)?;
    bridge.execute_cli(args)
}

pub struct PortableDataDirOverrideGuard {
    previous: Option<PathBuf>,
    active: bool,
}

impl PortableDataDirOverrideGuard {
    pub fn set(path: Option<PathBuf>) -> Self {
        if let Some(path) = path {
            let previous =
                lico_foundation::platform::paths::set_portable_data_dir_override(Some(path));
            Self {
                previous,
                active: true,
            }
        } else {
            Self {
                previous: None,
                active: false,
            }
        }
    }
}

impl Drop for PortableDataDirOverrideGuard {
    fn drop(&mut self) {
        if self.active {
            lico_foundation::platform::paths::set_portable_data_dir_override(self.previous.take());
        }
    }
}
