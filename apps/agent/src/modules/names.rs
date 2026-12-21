//! `tailnet.refresh` on a router with ZTNET's network component: runs `ztnet refresh`, which reads
//! the tailnet's device names for the LAN at once instead of at ZTNET's next interval. The module
//! offers the capability only where ZTNET's command is installed, so a router without ZTNET shows
//! it as Not Supported.

use std::path::{Path, PathBuf};

use headquarter_protocol::{Action, CapabilityId};

use crate::modules::Actuator;
use crate::modules::changes::{Host, Shell};

/// Where ZTNET's OpenWrt package installs its command.
const ZTNET: &str = "usr/sbin/ztnet";

/// The actuator of `tailnet.refresh`.
pub struct Names {
    program: PathBuf,
    host: Box<dyn Host>,
}

impl Names {
    /// The actuator for the machine under `root`, normally `/`, or none when ZTNET is not there.
    pub fn find(root: &Path, host: Box<dyn Host>) -> Option<Self> {
        let program = root.join(ZTNET);
        program.is_file().then_some(Self { program, host })
    }

    /// The actuator on the real machine, when ZTNET is installed.
    pub fn builtin() -> Option<Self> {
        Self::find(Path::new("/"), Box::new(Shell))
    }
}

impl Actuator for Names {
    fn capability(&self) -> CapabilityId {
        CapabilityId::TailnetRefresh
    }

    fn apply(&mut self, action: &Action) -> Result<(), String> {
        let Action::TailnetRefresh(_) = action else {
            return Err("this module only refreshes tailnet names".to_owned());
        };
        let program = self
            .program
            .to_str()
            .ok_or_else(|| "the ztnet path is not text".to_owned())?;
        let result = self.host.run(program, &["refresh"]).map(drop);
        match &result {
            Ok(()) => tracing::info!("agent.tailnet.refreshed"),
            Err(reason) => tracing::warn!(reason = %reason, "agent.tailnet.refresh.failed"),
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::fs;
    use std::rc::Rc;
    use std::time::Duration;

    use headquarter_protocol::{Refresh, Update};

    use super::*;

    struct Fake {
        calls: Rc<RefCell<Vec<String>>>,
        answer: Result<String, String>,
    }

    impl Host for Fake {
        fn run(&mut self, program: &str, arguments: &[&str]) -> Result<String, String> {
            self.calls
                .borrow_mut()
                .push(format!("{program} {}", arguments.join(" ")));
            self.answer.clone()
        }

        fn pause(&mut self, _duration: Duration) {}
    }

    fn root(name: &str, ztnet: bool) -> PathBuf {
        let root = std::env::temp_dir().join(format!("hq-names-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("usr/sbin")).expect("directory");
        if ztnet {
            fs::write(root.join(ZTNET), "#!/bin/sh\n").expect("ztnet");
        }
        root
    }

    #[test]
    fn runs_ztnet_refresh_only_where_ztnet_is_installed() {
        let calls = Rc::new(RefCell::new(Vec::new()));
        let fake = |answer| {
            Box::new(Fake {
                calls: calls.clone(),
                answer,
            })
        };
        assert!(Names::find(&root("absent", false), fake(Ok(String::new()))).is_none());

        let root = root("present", true);
        let mut names = Names::find(&root, fake(Ok(String::new()))).expect("ztnet");
        assert_eq!(names.capability(), CapabilityId::TailnetRefresh);
        assert_eq!(names.apply(&Action::TailnetRefresh(Refresh {})), Ok(()));
        assert_eq!(
            *calls.borrow(),
            [format!("{} refresh", root.join(ZTNET).display())]
        );

        let mut failing =
            Names::find(&root, fake(Err("ztnet returned exit code 1".to_owned()))).expect("ztnet");
        assert_eq!(
            failing.apply(&Action::TailnetRefresh(Refresh {})),
            Err("ztnet returned exit code 1".to_owned())
        );
        assert!(
            names
                .apply(&Action::AgentUpdate(Update {
                    version: "0.2.0".to_owned()
                }))
                .is_err()
        );
        assert_eq!(calls.borrow().len(), 2);
        let _ = fs::remove_dir_all(root);
    }
}
