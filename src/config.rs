use serde::{Deserialize, Serialize};

#[derive(Default, Clone, Serialize, Deserialize, Debug)]
pub struct Config{
    pub num_nodes: usize,
    pub threshold: usize,
}