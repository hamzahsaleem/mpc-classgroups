use std::fmt;

#[derive(Debug)]
pub enum MPCError {
    InsufficientShares { current: usize, required: usize },
    InsufficientValidShares { current: usize, required: usize },
    InterpolationError,
}

impl fmt::Display for MPCError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MPCError::InsufficientShares { current, required } => {
                write!(f, "Insufficient shares for MPC computation: {} provided, {} required", current, required)
            }
            MPCError::InsufficientValidShares { current, required } => {
                write!(f, "Insufficient valid shares for MPC computation: {} provided, {} required", current, required)
            }
            MPCError::InterpolationError => write!(f, "Error occurred during interpolation"),
        }
    }
}
