import Simplicity2Lean.Statement

open Simplicity2Lean

namespace Contracts.OptionOffer

-- ∀ environment, witness,
--    successful_execution(environment, witness)
--    → environment.current_index ≤ 1
--
-- In our option_offer.simf every execution pass requres for current indext to be lower or equal to 1.
-- For Exercise `current_index() ≤ 1`, for Withdraw `current_index() = 0`, and for Expiry `current_index() ≤ 1`
-- In general, in `Policy.lean` we define what we want to be true. `Spec.lean` proves why it is true.
-- So in preactice (in ideal world) this policy and spec should be **independently** developed from the contracts.
def Policy (env : ElementsEnv) (_ : ElementsTrace) : Prop :=
  env.ix.toNat ≤ 1

end Contracts.OptionOffer