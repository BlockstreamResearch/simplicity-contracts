### Option Offer business logic formalization 

We start with the contract developed, tested, etc. 

We prepared the `lean/context/offer.args` where private key from `USER_PUBKEY` is a `0000000000000000000000000000000000000000000000000000000000000001`

Next we use the following command to extract `Skel.lean`, `Live.lean` and `Program.base64`

```bash
simc -a lean/context/offer.args \
crates/contracts/simf/option_offer.simf |
simplicity2lean extract - \
--module Contracts.OptionOffer \
--out-dir lean/Contracts/OptionOffer
```

Received output: 

```
Warning: no compiler version directive at the top of the file; consider adding `simc "0.10.0";`
cmr=4ecdd17e49452f4ab131456623ac92e25b5e6658816d0c8dccb98a6807a21bb1 nodes=499 witnesses=2 hidden_edges=4 fail_sites=4 jets=bip_0340_verify,check_lock_time,current_index,div_mod_64,eq_1,eq_256,eq_32,eq_64,input_amount,input_script_hash,le_32,multiply_64,output_amount,output_script_hash,sig_all_hash,subtract_64,verify
```

#### Setup of lake workspace 

We did a setup of lake project.

Firstly: 
```bash
echo 'leanprover/lean4:v4.31.0' > lean-toolchain
```

Then created `lakefile.toml` and ran:
```bash
lake update
lake build Contracts.OptionOffer.Live
```

Both passed. 

#### Create a first policy 

We created a `lean/Contracts/OptionOffer/Policy.lean` (see it to understand which policy we are trying to prove)

The 
```bash
lake build Contracts.OptionOffer.Policy
```
has passed. 

#### Preparing a spec to prove the policy 

We created a `lean/Contracts/OptionOffer/Spec.lean` (see it to understand the details of specifying a proof for the desired policy)

The important conceptual shift is that we are writing a function that consumes arbitrary execution conditions and produces mathematical evidence that our policy holds.

#### Complete the safety part of the Spec

We formally established that every successful execution of our extracted 
Option Offer contract requires the current input index to be either 0 or 1.

The natural next step is **liveness**.

We've proved that every successful execution satisfies our policy. 
Now we'll want to prove that at least one successful execution actually exists.

Otherwise, a contract that always fails would satisfy our policy too.

In safety part we mainly want to be able to ensure that the contract would be executed within 

#### Complete the liveness part 

The next step of liveness is completed, see the Spec.lean.

### Verifying a claim (a claim is combination of safety and liveness)

TBD