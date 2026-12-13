import Contracts.OptionOffer.Skel
import Contracts.OptionOffer.Policy
import Examples.Common
import Contracts.OptionOffer.Live

open Simplicity Simplicity2Lean Examples.Common

namespace Contracts.OptionOffer

-- this lemma says that if a postcondition holds for **every possible output and trace**,
-- it holds after any deterministic program fragment.
private theorem wp_of_forall {env : ElementsEnv} {k : Skel ElementsJet}
    {Q : UVal → ElementsTrace → Prop} {x : UVal} {tr : ElementsTrace}
    (hd : k.isDet = true) (h : ∀ y t, Q y t) :
    wp ElementsJet.jetSem env k Q x tr := by
  induction k generalizing Q x tr with
  | iden | unit | word => exact h _ _
  | jet => exact fun _ _ _ _ => h _ _
  | fail => trivial
  | witness | hidden => cases hd
  | injl _ ih | injr _ ih => exact ih hd fun _ _ => h _ _
  | take _ ih | drop _ ih =>
    cases x <;> first | exact ih hd h | trivial
  | comp _ _ l r | pair _ _ l r =>
    obtain ⟨hl, hr⟩ := Bool.and_eq_true_iff.mp hd
    exact l hl fun _ _ => r hr fun _ _ => h _ _
  | case _ _ l r =>
    obtain ⟨hl, hr⟩ := Bool.and_eq_true_iff.mp hd
    unfold wp
    split <;> first | exact l hl h | exact r hr h | trivial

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
    | .inl args => by
          cases args with
          | pair amount change =>
            refine jet_wp_unit rfl <| wp_le .w32 fun _ hindex => ?_
            change env.ix.toNat ≤ 1 at hindex
            exact wp_of_forall rfl fun _ _ => hindex
          | _ => trivial

    -- Withdraw
    | .inr (.inl _) => by
          refine jet_wp_unit rfl <| wp_eq .w32 fun _ _ hindex => ?_
          have hle : env.ix.toNat ≤ 1 := by
            rw [hindex]
            decide
          exact wp_of_forall rfl fun _ _ => hle

    -- Expiry
    | .inr (.inr _) => by
        refine jet_wp_elim fun _ hlock => ?_
        refine jet_wp_unit rfl <| wp_le .w32 fun _ hindex => ?_
        change env.ix.toNat ≤ 1 at hindex
        exact wp_of_forall rfl fun _ _ => hindex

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

private def withdrawEnv : ElementsEnv :=
  let asset := Hash256.ofBitVec 0x3333333333333333333333333333333333333333333333333333333333333333

  let input := Elements.prepareInput
    ⟨.zero, 0, 0xffffffff, .zero, none, .zero⟩ none
    (.explicit asset) (.explicit 100)
    ⟨.zero, .zero, .absent, .absent, [], []⟩

  let output := Elements.prepareOutput
    (.explicit asset) (.explicit 100) .absent [0x51] [] []

  Elements.run (Elements.prepareCache ⟨⟨2, 0, .zero⟩, [input], [output]⟩)
    ⟨0xbe, .ofBitVec (BitVec.ofNat 256 Secp.G.1), cmr, []⟩ .zero 0

private def withdrawWitness : Witness where
  w0 := testSig withdrawEnv .one
  w1 := .inr (.inl ())

theorem live : ElementsLive cmr skel prog := by
  refine ⟨withdrawEnv, withdrawWitness, ?_, rfl,
    prog_agree withdrawWitness, ?_⟩
  · exact {
    inputs := fun _ h => ⟨_, _, _, _, _, List.mem_singleton.mp h⟩
    outputs := fun _ h => ⟨_, _, _, _, _, _, List.mem_singleton.mp h⟩
    counts := by decide
    hashes := rfl
    current := by decide
    path := by decide
    computed := rfl
  }
  · decide +kernel

theorem claim : Claim cmr Policy :=
  claim_of_certified_live certified live

end Contracts.OptionOffer