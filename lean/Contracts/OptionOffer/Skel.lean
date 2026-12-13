import Simplicity2Lean
open Simplicity Simplicity2Lean
namespace Contracts.OptionOffer

def s0 : Skel ElementsJet :=
  .comp (.comp (.pair (.comp .unit (.jet .currentIndex)) (.comp .unit (.word 5 0x00000001)))
      (.jet (.core (.scalar (.le .w32)))))
    (.jet (.core .verify))
def s1 : Skel ElementsJet := .comp (.pair .iden .unit) (.case (.fail .zero .zero) (.take .iden))
def s2 : Skel ElementsJet :=
  .pair (.comp (.comp .unit (.word 5 0x00000000)) (.comp (.comp .iden (.jet .inputScriptHash)) s1))
    .iden
def s3 : Skel ElementsJet :=
  .comp (.comp (.pair (.comp (.comp .unit (.word 5 0x00000001))
          (.comp (.comp .iden (.jet .inputScriptHash)) s1))
        (.take .iden))
      (.jet (.core .eq256)))
    (.jet (.core .verify))
def s4 : Skel ElementsJet := .word 8 0x1111111111111111111111111111111111111111111111111111111111111111
def s5 : Skel ElementsJet := .pair (.drop (.drop (.take .iden))) (.drop (.drop (.drop (.drop .iden))))
def s6 : Skel ElementsJet :=
  .comp (.pair (.take .iden) .iden)
    (.comp (.pair (.comp (.take (.take .iden)) s1) .iden)
    (.comp (.pair (.comp (.drop (.take (.drop .iden))) s1) .iden)
    (.pair (.drop (.take .iden)) (.take .iden))))
def s7 : Skel ElementsJet := .comp (.pair (.comp (.comp .iden (.jet .inputAmount)) s1) .iden) s6
def s8 : Skel ElementsJet :=
  .comp (.drop (.drop (.take .iden)))
    (.comp (.pair (.comp (.comp (.pair (.comp (.comp .iden (.jet .inputScriptHash)) s1)
              (.comp (.comp .iden (.jet .outputScriptHash)) s1))
            (.jet (.core .eq256)))
          (.jet (.core .verify))) .unit)
    (.drop .iden))
def s9 : Skel ElementsJet := .comp (.pair (.comp (.comp .iden (.jet .outputAmount)) s1) .iden) s6
def s10 : Skel ElementsJet :=
  .pair (.comp (.comp (.pair (.take (.take .iden)) (.drop (.drop (.take .iden)))) (.jet (.core .eq256)))
      (.jet (.core .verify)))
    (.comp (.pair (.comp (.comp (.pair (.take (.drop .iden)) (.drop (.drop (.drop .iden))))
            (.jet (.core (.scalar (.eq .w64)))))
          (.jet (.core .verify))) .unit)
      (.drop .iden))
def s11 : Skel ElementsJet := .comp (.pair (.comp (.take .iden) s9) .iden) (.comp s10 (.drop .iden))
def s12 : Skel ElementsJet :=
  .comp (.pair (.comp (.pair (.drop (.drop (.drop (.take .iden))))
          (.pair (.drop (.drop (.drop (.drop (.take (.take .iden)))))) (.take (.drop .iden)))) s11)
      .unit)
    (.drop .iden)
def s13 : Skel ElementsJet :=
  .comp (.pair (.comp (.pair (.drop (.take (.drop .iden)))
          (.drop (.drop (.drop (.take (.drop .iden))))))
        (.jet (.core (.scalar (.subtract .w64))))) .iden)
    (.comp (.pair (.comp (.take (.take .iden))
          (.comp (.pair (.comp (.comp (.pair .iden (.comp .unit (.word 0 0b0)))
                  (.jet (.core (.scalar (.eq .w1)))))
                (.jet (.core .verify))) .unit)
          (.drop .iden))) s12)
    (.drop .iden))
def s14 : Skel ElementsJet :=
  .comp (.pair (.drop (.drop (.drop (.drop .iden)))) .iden)
    (.case (.comp (.comp (.pair (.drop (.drop (.drop (.take (.drop .iden)))))
            (.drop (.take (.drop .iden))))
          (.jet (.core (.scalar (.eq .w64)))))
        (.jet (.core .verify)))
      (.comp (.pair s8 s13) (.drop .iden)))
def s15 : Skel ElementsJet :=
  .comp (.pair (.comp (.take .iden) s7) .iden)
    (.comp (.pair (.comp (.comp (.pair (.comp (.comp (.drop (.take .iden)) (.jet .inputScriptHash)) s1)
              (.drop (.drop (.drop (.take .iden)))))
            (.jet (.core .eq256)))
          (.jet (.core .verify))) s14)
    (.drop .iden))
def s16 : Skel ElementsJet := .word 8 0x2222222222222222222222222222222222222222222222222222222222222222
def s17 : Skel ElementsJet :=
  .comp (.pair (.drop (.drop (.drop (.drop .iden)))) .iden)
    (.case (.pair (.comp .unit (.word 5 0x00000000))
        (.pair (.comp .unit (.word 5 0x00000001)) (.comp .unit (.word 5 0x00000002))))
      (.pair (.comp .unit (.word 5 0x00000002))
        (.pair (.comp .unit (.word 5 0x00000003)) (.comp .unit (.word 5 0x00000004)))))
def s18 : Skel ElementsJet :=
  .comp (.pair (.take (.take .iden)) (.drop (.drop (.drop (.take .iden)))))
    (.comp (.pair (.comp (.comp (.pair (.comp (.comp (.take .iden) (.jet .outputScriptHash)) s1)
              (.drop .iden))
            (.jet (.core .eq256)))
          (.jet (.core .verify))) .unit)
    (.drop .iden))
def s19 : Skel ElementsJet := .word 8 0x3333333333333333333333333333333333333333333333333333333333333333
def s20 : Skel ElementsJet :=
  .comp (.comp (.pair (.take (.take .iden)) (.comp .unit s19)) (.jet (.core .eq256)))
    (.jet (.core .verify))
def s21 : Skel ElementsJet :=
  .pair (.comp (.comp (.pair (.take (.take .iden)) (.drop (.drop (.drop .iden))))
        (.jet (.core (.scalar (.eq .w64)))))
      (.jet (.core .verify)))
    (.comp (.pair (.comp (.comp (.pair (.take (.drop .iden)) (.comp .unit (.word 6 0x0000000000000000)))
            (.jet (.core (.scalar (.eq .w64)))))
          (.jet (.core .verify))) .unit)
      (.drop .iden))
def s22 : Skel ElementsJet :=
  .comp (.pair (.take (.drop .iden))
      (.pair (.comp .unit (.word 6 0x000000000000000a))
        (.drop (.drop (.drop (.drop (.drop (.take .iden))))))))
    (.comp (.pair (.comp (.pair (.take .iden) (.drop (.take .iden)))
          (.jet (.core (.scalar (.divMod .w64))))) .iden)
    (.comp s21 (.drop .iden)))
def s23 : Skel ElementsJet :=
  .pair (.comp (.pair (.drop (.take (.drop (.take .iden))))
        (.pair (.comp .unit s4) (.drop (.drop (.drop (.drop (.drop (.take .iden)))))))) s11)
    (.comp (.pair (.comp (.pair (.drop (.take (.drop (.drop .iden))))
            (.pair (.comp .unit s16) (.drop (.drop (.take (.drop .iden)))))) s11) .unit)
      (.drop .iden))
def s24 : Skel ElementsJet :=
  .pair s18
    (.comp (.pair (.comp (.take (.take .iden)) s9) .iden)
      (.comp (.pair s20 (.comp (.pair s22 (.comp s23 (.drop .iden))) (.drop .iden))) (.drop .iden)))
def s25 : Skel ElementsJet :=
  .pair (.comp (.pair (.comp .unit (.word 5 0x00000001))
        (.pair (.pair (.comp .unit s16) (.take (.drop .iden))) s5)) s15)
    (.comp (.pair s17 .iden) (.comp s24 (.drop .iden)))
def s26 : Skel ElementsJet :=
  .comp (.pair (.comp (.pair (.comp .unit (.word 5 0x00000000))
          (.pair (.pair (.comp .unit s4) (.drop (.drop (.drop (.take .iden))))) s5)) s15)
      (.comp s25 (.drop .iden)))
    (.drop .iden)
def s27 : Skel ElementsJet :=
  .comp (.pair (.comp (.pair (.drop (.take .iden)) (.comp .unit (.word 6 0x000000000000000a)))
        (.jet (.core (.scalar (.multiply .w64))))) .iden)
    (.comp (.pair (.comp (.take .iden) .iden) .iden)
    (.comp (.pair (.comp (.comp (.pair (.take (.take .iden)) (.comp .unit (.word 6 0x0000000000000000)))
            (.jet (.core (.scalar (.eq .w64)))))
          (.jet (.core .verify))) s26)
    (.drop .iden)))
def s28 : Skel ElementsJet :=
  .comp (.pair (.take .iden) .iden)
    (.comp (.pair (.take (.take .iden)) (.take (.drop .iden)))
    (.comp (.pair s0 (.comp s2 (.comp (.pair s3 s27) (.drop .iden)))) (.drop .iden)))
def s29 : Skel ElementsJet := .word 8 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798
def s30 : Skel ElementsJet :=
  .comp (.pair (.comp .unit (.jet .sigAllHash)) .iden)
    (.comp (.pair (.comp (.pair (.pair (.comp .unit s29) (.take .iden)) (.drop .iden))
          (.jet (.core (.curve .bip0340Verify)))) .unit)
    (.drop .iden))
def s31 : Skel ElementsJet :=
  .comp (.pair (.comp (.drop .iden) s30)
      (.comp (.pair (.comp (.pair (.comp .unit (.word 5 0x00000000))
              (.pair (.comp .unit s19) (.take (.drop .iden)))) s11) .unit)
        (.drop .iden)))
    (.drop .iden)
def s32 : Skel ElementsJet :=
  .pair (.comp (.comp (.pair (.comp .unit (.jet .currentIndex)) (.comp .unit (.word 5 0x00000000)))
        (.jet (.core (.scalar (.eq .w32)))))
      (.jet (.core .verify)))
    (.comp (.pair (.comp (.comp .unit (.word 5 0x00000000)) s7) .iden)
      (.comp (.pair s20 s31) (.drop .iden)))
def s33 : Skel ElementsJet :=
  .pair (.comp (.pair (.comp .unit (.word 5 0x00000000))
        (.pair (.comp .unit s4) (.drop (.take (.drop .iden))))) s11)
    (.comp (.pair (.comp (.pair (.comp .unit (.word 5 0x00000001))
            (.pair (.comp .unit s16) (.take (.drop .iden)))) s11) .unit)
      (.drop .iden))
def s34 : Skel ElementsJet :=
  .pair (.comp (.comp (.pair (.take (.take .iden)) (.comp .unit s16)) (.jet (.core .eq256)))
      (.jet (.core .verify)))
    (.comp (.pair (.comp (.drop (.drop (.drop .iden))) s30) (.comp s33 (.drop .iden))) (.drop .iden))
def s35 : Skel ElementsJet :=
  .pair (.comp (.comp (.pair (.take (.take .iden)) (.comp .unit s4)) (.jet (.core .eq256)))
      (.jet (.core .verify)))
    (.comp (.pair (.comp (.comp .unit (.word 5 0x00000001)) s7) .iden) (.comp s34 (.drop .iden)))
def s36 : Skel ElementsJet :=
  .comp (.pair s0
      (.comp s2
        (.comp (.pair s3
            (.comp (.pair (.comp (.comp .unit (.word 5 0x00000000)) s7) .iden)
              (.comp s35 (.drop .iden))))
        (.drop .iden))))
    (.drop .iden)
def s37 : Skel ElementsJet :=
  .case (.comp (.drop (.drop (.take .iden))) (.comp s32 (.drop .iden)))
    (.comp (.drop (.drop (.take .iden)))
      (.comp (.pair (.comp (.comp .unit (.word 5 0x6b49d200)) (.jet .checkLockTime)) s36)
      (.drop .iden)))

private theorem cmr_w0 : Merkle.wordCmr 5 0x00000001 =
    .ofBitVec 0xaf8eb8dc524f44038d45c48d83dfcb8677ae7ee660bf4038290e8084378a50c1#256 := by
  simp only [wordCmr_eq_fast]; decide +kernel
private theorem cmr_s0 : s0.cmr ElementsJet.jetRoot =
    .ofBitVec 0xa65783eebae2063704f0cb8f0f75ae839325892ca7e4466215b2cfbf419d1ea2#256 := by
  simp only [s0, Skel.cmr, cmr_w0]; decide +kernel
private theorem cmr_w1 : Merkle.wordCmr 5 0x00000000 =
    .ofBitVec 0xf9bfa626d025ff46f4571015bd6e42e6b68d834783bf6e638c56871b2ca081e2#256 := by
  simp only [wordCmr_eq_fast]; decide +kernel
private theorem cmr_s1 : s1.cmr ElementsJet.jetRoot =
    .ofBitVec 0xdd67fc7774adaf0519ee441bbe5649f2f55133564903721de4735f14d067ca2a#256 := by
  simp only [s1, Skel.cmr]; decide +kernel
private theorem cmr_s2 : s2.cmr ElementsJet.jetRoot =
    .ofBitVec 0x57a823cc15ed8f603c86888a262303228d0fa9ebc1d2e0ec7328d64be5303f88#256 := by
  simp only [s2, Skel.cmr, cmr_w1, cmr_s1]; decide +kernel
private theorem cmr_s3 : s3.cmr ElementsJet.jetRoot =
    .ofBitVec 0xb531c3d08d8592f44e3f5b65cba0c744d4ed65e2c0000af4c62b550c01b6cd2e#256 := by
  simp only [s3, Skel.cmr, cmr_w0, cmr_s1]; decide +kernel
private theorem cmr_w2 : Merkle.wordCmr 6 0x000000000000000a =
    .ofBitVec 0x5ad7d7bf5c4a3c2ede84064354278ae595d733da0faed52bcb2947d362f0e486#256 := by
  simp only [wordCmr_eq_fast]; decide +kernel
private theorem cmr_w3 : Merkle.wordCmr 6 0x0000000000000000 =
    .ofBitVec 0xc38303f2e4b6fc78ed520b593c18de46293e117c0ebfeb9af8b61593e0869ea2#256 := by
  simp only [wordCmr_eq_fast]; decide +kernel
private theorem cmr_s4 : s4.cmr ElementsJet.jetRoot =
    .ofBitVec 0x00e2d6e97b5c043b8523650eae918958cbcd92c59275359b4ee93035f3653307#256 := by
  simp only [s4, Skel.cmr, wordCmr_eq_fast]; decide +kernel
private theorem cmr_s5 : s5.cmr ElementsJet.jetRoot =
    .ofBitVec 0xbe262450ea16d15cb4ef407620a43daf3ac9821d15307404ccf92604bc135b27#256 := by
  simp only [s5, Skel.cmr]; decide +kernel
private theorem cmr_s6 : s6.cmr ElementsJet.jetRoot =
    .ofBitVec 0x67b76324f894199016249e2e4058716551856987dee4cde60ba5771169a90685#256 := by
  simp only [s6, Skel.cmr, cmr_s1]; decide +kernel
private theorem cmr_s7 : s7.cmr ElementsJet.jetRoot =
    .ofBitVec 0x0ca3abf5a9b318e99cb2f6483d14ca321e2c206dfd1388e9bc457fbddd829f5a#256 := by
  simp only [s7, Skel.cmr, cmr_s1, cmr_s6]; decide +kernel
private theorem cmr_s8 : s8.cmr ElementsJet.jetRoot =
    .ofBitVec 0x25040dbd9a2ecd0a7bed63819dfa04be870f4503add57355a9dd8ff9161bda3c#256 := by
  simp only [s8, Skel.cmr, cmr_s1]; decide +kernel
private theorem cmr_w4 : Merkle.wordCmr 0 0b0 =
    .ofBitVec 0xa51cfd799d0bc368f48208032fc3881953f35aa7fd2b985cb237cbad143e30d2#256 := by
  simp only [wordCmr_eq_fast]; decide +kernel
private theorem cmr_s9 : s9.cmr ElementsJet.jetRoot =
    .ofBitVec 0x4d75c8c987a8fc87ff8a3e1e6521a3de07809395c792815f56ffb476006de102#256 := by
  simp only [s9, Skel.cmr, cmr_s1, cmr_s6]; decide +kernel
private theorem cmr_s10 : s10.cmr ElementsJet.jetRoot =
    .ofBitVec 0x17ed50def07f244d5181a8ef36f02a146ab2210de76a262d4cbc6dd158fd0c79#256 := by
  simp only [s10, Skel.cmr]; decide +kernel
private theorem cmr_s11 : s11.cmr ElementsJet.jetRoot =
    .ofBitVec 0x57eea924b280edff5c1410132107665f2a3ca06757b2e02eb9b8d9530fc65d80#256 := by
  simp only [s11, Skel.cmr, cmr_s9, cmr_s10]; decide +kernel
private theorem cmr_s12 : s12.cmr ElementsJet.jetRoot =
    .ofBitVec 0x7573f8606ce1bd576c28dda660ab4ddeca9d2d837a807346848f064a937edd2b#256 := by
  simp only [s12, Skel.cmr, cmr_s11]; decide +kernel
private theorem cmr_s13 : s13.cmr ElementsJet.jetRoot =
    .ofBitVec 0x42115160c3e1a18da3d666f72c3caa3b574d622088a239157c79b88c5fce69fe#256 := by
  simp only [s13, Skel.cmr, cmr_w4, cmr_s12]; decide +kernel
private theorem cmr_s14 : s14.cmr ElementsJet.jetRoot =
    .ofBitVec 0x024fd0927b8b24332edb4595616b0a711447c05a4e51e2a0e420a2c5bd2e100d#256 := by
  simp only [s14, Skel.cmr, cmr_s8, cmr_s13]; decide +kernel
private theorem cmr_s15 : s15.cmr ElementsJet.jetRoot =
    .ofBitVec 0xbf8ba1458d0678bb936954cb715be6ea395bef28786826addcdff1b4249d259e#256 := by
  simp only [s15, Skel.cmr, cmr_s1, cmr_s7, cmr_s14]; decide +kernel
private theorem cmr_s16 : s16.cmr ElementsJet.jetRoot =
    .ofBitVec 0x67575860b87d5598daf5cf721ab4264304611be24c94aaf8b06d4ce56a9a1a2a#256 := by
  simp only [s16, Skel.cmr, wordCmr_eq_fast]; decide +kernel
private theorem cmr_w5 : Merkle.wordCmr 5 0x00000002 =
    .ofBitVec 0xb6a12130a01e61a3fe6f1a08438efe0f1dedc8e66896b3670bdbf3e914c8171f#256 := by
  simp only [wordCmr_eq_fast]; decide +kernel
private theorem cmr_w6 : Merkle.wordCmr 5 0x00000003 =
    .ofBitVec 0x5275b12243e46e7c26347f9cc391c2c7b3f582cd74efd06e6beba90092942f5c#256 := by
  simp only [wordCmr_eq_fast]; decide +kernel
private theorem cmr_w7 : Merkle.wordCmr 5 0x00000004 =
    .ofBitVec 0xf58d603c427180104eefc37998e8f75c7fd299f4e72f43a352dccbdd8c86a146#256 := by
  simp only [wordCmr_eq_fast]; decide +kernel
private theorem cmr_s17 : s17.cmr ElementsJet.jetRoot =
    .ofBitVec 0x6ac14cd8ee31edc1f462f2639bca8e0edbb16580c25b2ec0e262c27709e726de#256 := by
  simp only [s17, Skel.cmr, cmr_w0, cmr_w1, cmr_w5, cmr_w6, cmr_w7]; decide +kernel
private theorem cmr_s18 : s18.cmr ElementsJet.jetRoot =
    .ofBitVec 0x94c6839087cb751ca0098b84834f1662623c934415dda58f02725721ce37161d#256 := by
  simp only [s18, Skel.cmr, cmr_s1]; decide +kernel
private theorem cmr_s19 : s19.cmr ElementsJet.jetRoot =
    .ofBitVec 0xbf9f3fd46280b61d35d1992e4985c6118767a98c76483a3df6081bfb3b6d25c6#256 := by
  simp only [s19, Skel.cmr, wordCmr_eq_fast]; decide +kernel
private theorem cmr_s20 : s20.cmr ElementsJet.jetRoot =
    .ofBitVec 0x685732e9aabfcd785788a780975d69f547a08dd0138181e5baf4fce334cd987c#256 := by
  simp only [s20, Skel.cmr, cmr_s19]; decide +kernel
private theorem cmr_s21 : s21.cmr ElementsJet.jetRoot =
    .ofBitVec 0x0bc0048a15f0b5d459ff33a89a64f1126d3a6b10883811e2446649bfe23675f0#256 := by
  simp only [s21, Skel.cmr, cmr_w3]; decide +kernel
private theorem cmr_s22 : s22.cmr ElementsJet.jetRoot =
    .ofBitVec 0xf266d2600a014d80d4509ebfd6fcbed728375c391f8a6c7c1dd5125ffa03765d#256 := by
  simp only [s22, Skel.cmr, cmr_w2, cmr_s21]; decide +kernel
private theorem cmr_s23 : s23.cmr ElementsJet.jetRoot =
    .ofBitVec 0xe130d57014c55b20af754788ebef2f6fdbf831a81977892e12d9da28ad94d05c#256 := by
  simp only [s23, Skel.cmr, cmr_s4, cmr_s11, cmr_s16]; decide +kernel
private theorem cmr_s24 : s24.cmr ElementsJet.jetRoot =
    .ofBitVec 0x2c3b04e99a6931ab94939bb17633940011ce16ee5322d850d27fc21e1f973c0c#256 := by
  simp only [s24, Skel.cmr, cmr_s9, cmr_s18, cmr_s20, cmr_s22, cmr_s23]; decide +kernel
private theorem cmr_s25 : s25.cmr ElementsJet.jetRoot =
    .ofBitVec 0x4f0cbc93a34752dac41a97c6b7fb842ce3345e2b35ab1fdb334e4a50f54292ec#256 := by
  simp only [s25, Skel.cmr, cmr_w0, cmr_s5, cmr_s15, cmr_s16, cmr_s17, cmr_s24]; decide +kernel
private theorem cmr_s26 : s26.cmr ElementsJet.jetRoot =
    .ofBitVec 0xb119f9cc6397d1a702be73dc2962c74f898819fe03811e557b59b97ab4d615e4#256 := by
  simp only [s26, Skel.cmr, cmr_w1, cmr_s4, cmr_s5, cmr_s15, cmr_s25]; decide +kernel
private theorem cmr_s27 : s27.cmr ElementsJet.jetRoot =
    .ofBitVec 0xd1302358639b7db483e1b6085c4252b536636aad5afd6369394a73547eca475d#256 := by
  simp only [s27, Skel.cmr, cmr_w2, cmr_w3, cmr_s26]; decide +kernel
private theorem cmr_s28 : s28.cmr ElementsJet.jetRoot =
    .ofBitVec 0x0e1bb6851a262e87c93d70ccf179b4648663e5eeac7a9885dc306414ef9eb17a#256 := by
  simp only [s28, Skel.cmr, cmr_s0, cmr_s2, cmr_s3, cmr_s27]; decide +kernel
private theorem cmr_s29 : s29.cmr ElementsJet.jetRoot =
    .ofBitVec 0xe56d6a389be8990b0737ef46b172d1fd30d7272d504e2aa5da591e4e5e5ec945#256 := by
  simp only [s29, Skel.cmr, wordCmr_eq_fast]; decide +kernel
private theorem cmr_s30 : s30.cmr ElementsJet.jetRoot =
    .ofBitVec 0xa5f5f572f19d1dc9a4b9543a78798ccd9bc2e182c496185eb79f33a3c9b620a8#256 := by
  simp only [s30, Skel.cmr, cmr_s29]; decide +kernel
private theorem cmr_s31 : s31.cmr ElementsJet.jetRoot =
    .ofBitVec 0xe32a6cb0082956d647a69f92912567143bd07c44df7e9f5d8fc55d39c3cb1d87#256 := by
  simp only [s31, Skel.cmr, cmr_w1, cmr_s11, cmr_s19, cmr_s30]; decide +kernel
private theorem cmr_s32 : s32.cmr ElementsJet.jetRoot =
    .ofBitVec 0x24989f43439fba3cbcf56d1e2448f2bcf23383c9808a8e981cfc61732b56c018#256 := by
  simp only [s32, Skel.cmr, cmr_w1, cmr_s7, cmr_s20, cmr_s31]; decide +kernel
private theorem cmr_w8 : Merkle.wordCmr 5 0x6b49d200 =
    .ofBitVec 0xe2b49cb28c27e714c966c9d2f0f8105c61b995543351ace46141298e1f4e23db#256 := by
  simp only [wordCmr_eq_fast]; decide +kernel
private theorem cmr_s33 : s33.cmr ElementsJet.jetRoot =
    .ofBitVec 0x9ae26389f452b8db76792e46f7544771e59a0f1922d2ccc505d9fae27d494ce0#256 := by
  simp only [s33, Skel.cmr, cmr_w0, cmr_w1, cmr_s4, cmr_s11, cmr_s16]; decide +kernel
private theorem cmr_s34 : s34.cmr ElementsJet.jetRoot =
    .ofBitVec 0xef0844bc9ff1f98ed625f894ed00fb8743039011d6b89ddbafeeae6150a594fe#256 := by
  simp only [s34, Skel.cmr, cmr_s16, cmr_s30, cmr_s33]; decide +kernel
private theorem cmr_s35 : s35.cmr ElementsJet.jetRoot =
    .ofBitVec 0x8d27f20c2ae3439e096a2f963df1b9233f2427019557481d0eba60032c6732ff#256 := by
  simp only [s35, Skel.cmr, cmr_w0, cmr_s4, cmr_s7, cmr_s34]; decide +kernel
private theorem cmr_s36 : s36.cmr ElementsJet.jetRoot =
    .ofBitVec 0xdd4e327ce1fe1498b912d2fbb201e01a637ae74bda5c9ecf59c280a58f129648#256 := by
  simp only [s36, Skel.cmr, cmr_w1, cmr_s0, cmr_s2, cmr_s3, cmr_s7, cmr_s35]; decide +kernel
private theorem cmr_s37 : s37.cmr ElementsJet.jetRoot =
    .ofBitVec 0x2c858f980a214d91bfab4c1521ac2ee107b3e96dad7a5cb067e1643a8861222f#256 := by
  simp only [s37, Skel.cmr, cmr_w8, cmr_s32, cmr_s36]; decide +kernel

def cmr : Simplicity.Hash256 := Simplicity.Hash256.mk
  (BitVec.ofNat (nat_lit 32) (nat_lit 1322111358)) (BitVec.ofNat (nat_lit 32) (nat_lit 1229270858))
  (BitVec.ofNat (nat_lit 32) (nat_lit 2972796262)) (BitVec.ofNat (nat_lit 32) (nat_lit 598512354))
  (BitVec.ofNat (nat_lit 32) (nat_lit 1532913240)) (BitVec.ofNat (nat_lit 32) (nat_lit 2171407501))
  (BitVec.ofNat (nat_lit 32) (nat_lit 3434711656)) (BitVec.ofNat (nat_lit 32) (nat_lit 128064433))

def skel : Skel ElementsJet :=
  .comp (.pair .witness .iden)
    (.comp (.pair .witness .iden) (.case s28 (.comp (.pair (.take .iden) .iden) s37)))

theorem skel_cmr : skel.cmr ElementsJet.jetRoot = cmr := by
  simp only [skel, Skel.cmr, cmr_s28, cmr_s37]; decide +kernel

end Contracts.OptionOffer
