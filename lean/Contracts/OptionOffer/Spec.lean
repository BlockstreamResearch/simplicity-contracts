import Contracts.OptionOffer.Skel
import Contracts.OptionOffer.Policy

open Simplicity2Lean

namespace Contracts.OptionOffer

-- We are proving that the skeleton has the expected commitment and that every successful execution
-- agreeing with that skeleton satisfies our policy
theorem certified : ElementsCertified cmr skel Policy :=
  -- `elements_certified_of_wp` is an existing theorem from our library.
  -- WP stands for Weakest Precondition. It gives us a way to reason about what must hold whenever a program successfully executes.
  --
  --This theorem requires two proofs:
  -- 1. The skeleton computes the expected CMR. (first proof (`skel_cmr`) is already generated for us)
  -- 2. Successful execution satisfies the policy.
  elements_certified_of_wp skel_cmr fun env wf hcmr signature => fun
    -- Exercise
    | .inl args => by sorry

    -- Withdraw
    | .inr (.inl _) => by sorry

    -- Expiry
    | .inr (.inr _) => by sorry

    -- Invalid witness shapes
    -- Our WP machinery operates on an erased value representation called `UVal`.
    -- It has four constructors:
    --  .unit
    --  .pair
    --  .inl
    --  .inr
    -- Consequently, Lean requires us to consider shapes that cannot represent a
    -- valid path through the corresponding `case` combinators.
    --
    -- For those shapes, the WP reduces to `True`, which `trivial` proves automatically.
    | .unit | .pair _ _ | .inr .unit | .inr (.pair _ _) => trivial

end Contracts.OptionOffer