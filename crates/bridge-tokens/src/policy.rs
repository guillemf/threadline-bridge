//! What one licence may draw from the issuer in a month.

use thiserror::Error;

/// Draws a licence may make per month.
pub const MAX_DRAWS: u32 = 5;
/// Blinded messages one draw may carry.
pub const MAX_PER_DRAW: u32 = 80;
/// Tokens a licence may receive per month.
pub const MAX_PER_MONTH: u32 = 400;

/// What a licence has drawn so far in one month.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct Usage {
    /// Draws made.
    pub draws: u32,
    /// Tokens issued.
    pub tokens: u32,
}

/// Why a draw is refused. Each has a stable protocol code.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum Refusal {
    /// A draw asks for nothing, or for more than [`MAX_PER_DRAW`].
    #[error("draw size invalid")]
    DrawSize,
    /// [`MAX_DRAWS`] draws made already.
    #[error("too many draws this month")]
    TooManyDraws,
    /// The draw would take the month past [`MAX_PER_MONTH`].
    #[error("monthly token quota reached")]
    MonthQuota,
}

impl Refusal {
    /// Stable code sent to clients.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Self::DrawSize => "draw_size_invalid",
            Self::TooManyDraws => "draws_exhausted",
            Self::MonthQuota => "month_quota",
        }
    }
}

impl Usage {
    /// The usage after a draw of `requested` tokens, or why it is refused.
    ///
    /// # Errors
    /// [`Refusal`] when a cap would be crossed; nothing is counted then.
    pub fn after_draw(self, requested: u32) -> Result<Self, Refusal> {
        if requested == 0 || requested > MAX_PER_DRAW {
            return Err(Refusal::DrawSize);
        }
        if self.draws >= MAX_DRAWS {
            return Err(Refusal::TooManyDraws);
        }
        if self.tokens + requested > MAX_PER_MONTH {
            return Err(Refusal::MonthQuota);
        }
        Ok(Self {
            draws: self.draws + 1,
            tokens: self.tokens + requested,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_draw_must_ask_for_one_to_eighty_tokens() {
        assert_eq!(Usage::default().after_draw(0), Err(Refusal::DrawSize));
        assert_eq!(Usage::default().after_draw(81), Err(Refusal::DrawSize));
        assert_eq!(Usage::default().after_draw(80), Ok(Usage { draws: 1, tokens: 80 }));
    }

    #[test]
    fn five_draws_of_eighty_fit_the_month_and_a_sixth_does_not() {
        let used = (0..5).try_fold(Usage::default(), |usage, _| usage.after_draw(80));
        assert_eq!(used, Ok(Usage { draws: 5, tokens: 400 }));
        assert_eq!(used.unwrap().after_draw(1), Err(Refusal::TooManyDraws));
    }

    #[test]
    fn the_month_total_is_capped_at_four_hundred() {
        let used = Usage { draws: 2, tokens: 390 };
        assert_eq!(used.after_draw(11), Err(Refusal::MonthQuota));
        assert_eq!(used.after_draw(10), Ok(Usage { draws: 3, tokens: 400 }));
    }

    #[test]
    fn a_refused_draw_counts_nothing() {
        let used = Usage { draws: 5, tokens: 100 };
        let _ = used.after_draw(1);
        assert_eq!(used, Usage { draws: 5, tokens: 100 });
    }
}
