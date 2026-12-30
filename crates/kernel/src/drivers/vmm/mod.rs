//! Hypervisor / Virtual Machine Monitor drivers (`/dev/kvm` via AMD SVM).

pub mod kvm;
pub use nested_svm as nested;
pub mod npt;
pub use vmm_nested_multi as nested_multi;
