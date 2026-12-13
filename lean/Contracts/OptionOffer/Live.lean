import Contracts.OptionOffer.Skel
open Simplicity Simplicity2Lean
namespace Contracts.OptionOffer

private abbrev a0 : Ty := .prod (.word 6) (.word 0)
private abbrev a1 : Ty := .sum a0 (.word 0)
private abbrev a2 : Ty := .prod (.word 8) (.word 0)
private abbrev a3 : Ty := .prod (.word 0) (.word 8)
private abbrev a4 : Ty := .prod (.sum a3 (.word 8)) (.sum a3 (.word 6))
private abbrev a5 : Ty := .prod (.word 8) (.word 6)
private abbrev a6 : Ty := .prod (.word 9) .unit

structure Witness where
  w0 : (.word 9 : Ty).Sem
  w1 : (a1 : Ty).Sem

private def t0 : Term ElementsJet (.sum .unit (.word 8)) (.word 8) :=
  .comp (.pair .iden .unit) (.case (.fail .zero .zero) (.take .iden))
private theorem agree_t0 : Agree ElementsJet.jetRoot s1 t0 := by
  repeat constructor
private def t1 : Term ElementsJet (.prod (.word 7) (.prod (.word 7) (.prod (.word 8) a0))) a2 :=
  .pair (.drop (.drop (.take .iden))) (.drop (.drop (.drop (.drop .iden))))
private theorem agree_t1 : Agree ElementsJet.jetRoot s5 t1 := by
  repeat constructor
private def t2 : Term ElementsJet (.sum .unit a4) a4 :=
  .comp (.pair .iden .unit) (.case (.fail .zero .zero) (.take .iden))
private theorem agree_t2 : Agree ElementsJet.jetRoot s1 t2 := by
  repeat constructor
private def t3 : Term ElementsJet (.prod a4 (.word 5)) a5 :=
  .comp (.pair (.take .iden) .iden)
    (.comp (.pair (.comp (.take (.take .iden))
          (.comp (.pair .iden .unit) (.case (.fail .zero .zero) (.take .iden)))) .iden)
    (.comp (.pair (.comp (.drop (.take (.drop .iden)))
          (.comp (.pair .iden .unit) (.case (.fail .zero .zero) (.take .iden)))) .iden)
    (.pair (.drop (.take .iden)) (.take .iden))))
private theorem agree_t3 : Agree ElementsJet.jetRoot s6 t3 := by
  repeat constructor
private def t4 : Term ElementsJet (.word 5) a5 :=
  .comp (.pair (.comp (.comp .iden (.jet .inputAmount)) t2) .iden) t3
private theorem agree_t4 : Agree ElementsJet.jetRoot s7 t4 := by
  repeat first | exact agree_t2 | exact agree_t3 | constructor
private def t5 : Term ElementsJet (.word 5) a5 :=
  .comp (.pair (.comp (.comp .iden (.jet .outputAmount)) t2) .iden) t3
private theorem agree_t5 : Agree ElementsJet.jetRoot s9 t5 := by
  repeat first | exact agree_t2 | exact agree_t3 | constructor
private def t6 : Term ElementsJet (.prod (.word 5) a5) .unit :=
  .comp (.pair (.comp (.take .iden) t5) .iden)
    (.comp (.pair (.comp (.comp (.pair (.take (.take .iden)) (.drop (.drop (.take .iden))))
            (.jet (.core .eq256)))
          (.jet (.core .verify)))
        (.comp (.pair (.comp (.comp (.pair (.take (.drop .iden)) (.drop (.drop (.drop .iden))))
                (.jet (.core (.scalar (.eq .w64)))))
              (.jet (.core .verify))) .unit)
          (.drop .iden)))
    (.drop .iden))
private theorem agree_t6 : Agree ElementsJet.jetRoot s11 t6 := by
  repeat first | exact agree_t5 | constructor
private def t7 : Term ElementsJet (.prod (.word 5) (.prod a5 a2)) .unit :=
  .comp (.pair (.comp (.take .iden) t4) .iden)
    (.comp (.pair (.comp (.comp (.pair (.comp (.comp (.drop (.take .iden)) (.jet .inputScriptHash)) t0)
              (.drop (.drop (.drop (.take .iden)))))
            (.jet (.core .eq256)))
          (.jet (.core .verify)))
        (.comp (.pair (.drop (.drop (.drop (.drop .iden)))) .iden)
          (.case (.comp (.comp (.pair (.drop (.drop (.drop (.take (.drop .iden)))))
                  (.drop (.take (.drop .iden))))
                (.jet (.core (.scalar (.eq .w64)))))
              (.jet (.core .verify)))
            (.comp (.pair (.comp (.drop (.drop (.take .iden)))
                  (.comp (.pair (.comp (.comp (.pair (.comp (.comp .iden (.jet .inputScriptHash)) t0)
                            (.comp (.comp .iden (.jet .outputScriptHash)) t0))
                          (.jet (.core .eq256)))
                        (.jet (.core .verify))) .unit)
                  (.drop .iden)))
                (.comp (.pair (.comp (.pair (.drop (.take (.drop .iden)))
                        (.drop (.drop (.drop (.take (.drop .iden))))))
                      (.jet (.core (.scalar (.subtract .w64))))) .iden)
                  (.comp (.pair (.comp (.take (.take .iden))
                        (.comp (.pair (.comp (.comp (.pair .iden (.comp .unit (.word 0 0b0)))
                                (.jet (.core (.scalar (.eq .w1)))))
                              (.jet (.core .verify))) .unit)
                        (.drop .iden)))
                      (.comp (.pair (.comp (.pair (.drop (.drop (.drop (.take .iden))))
                              (.pair (.drop (.drop (.drop (.drop (.take (.take .iden))))))
                                (.take (.drop .iden)))) t6) .unit)
                        (.drop .iden)))
                  (.drop .iden))))
              (.drop .iden)))))
    (.drop .iden))
private theorem agree_t7 : Agree ElementsJet.jetRoot s15 t7 := by
  repeat first | exact agree_t0 | exact agree_t4 | exact agree_t6 | constructor
private def t8 : Term ElementsJet (.word 9) .unit :=
  .comp (.pair (.comp .unit (.jet .sigAllHash)) .iden)
    (.comp (.pair (.comp (.pair (.pair (.comp .unit
                (.word 8 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798))
              (.take .iden))
            (.drop .iden))
          (.jet (.core (.curve .bip0340Verify)))) .unit)
    (.drop .iden))
private theorem agree_t8 : Agree ElementsJet.jetRoot s30 t8 := by
  repeat constructor

def prog (w : Witness) : Term ElementsJet .unit .unit :=
  .comp (B := a6) (.pair (.witness w.w0) .iden)
    (.comp (B := .prod a1 a6) (.pair (.witness w.w1) .iden)
    (.case (.comp (.pair (.take .iden) .iden)
        (.comp (.pair (.take (.take .iden)) (.take (.drop .iden)))
        (.comp (.pair (.comp (.comp (.pair (.comp .unit (.jet .currentIndex))
                  (.comp .unit (.word 5 0x00000001)))
                (.jet (.core (.scalar (.le .w32)))))
              (.jet (.core .verify)))
            (.comp (.pair (.comp (.comp .unit (.word 5 0x00000000))
                  (.comp (.comp .iden (.jet .inputScriptHash)) t0)) .iden)
              (.comp (.pair (.comp (.comp (.pair (.comp (.comp .unit (.word 5 0x00000001))
                          (.comp (.comp .iden (.jet .inputScriptHash)) t0))
                        (.take .iden))
                      (.jet (.core .eq256)))
                    (.jet (.core .verify)))
                  (.comp (.pair (.comp (.pair (.drop (.take .iden))
                          (.comp .unit (.word 6 0x000000000000000a)))
                        (.jet (.core (.scalar (.multiply .w64))))) .iden)
                    (.comp (.pair (.comp (.take .iden) .iden) .iden)
                    (.comp (.pair (.comp (.comp (.pair (.take (.take .iden))
                              (.comp .unit (.word 6 0x0000000000000000)))
                            (.jet (.core (.scalar (.eq .w64)))))
                          (.jet (.core .verify)))
                        (.comp (.pair (.comp (.pair (.comp .unit (.word 5 0x00000000))
                                (.pair (.pair (.comp .unit
                                      (.word 8 0x1111111111111111111111111111111111111111111111111111111111111111))
                                    (.drop (.drop (.drop (.take .iden))))) t1)) t7)
                            (.comp (.pair (.comp (.pair (.comp .unit (.word 5 0x00000001))
                                    (.pair (.pair (.comp .unit
                                          (.word 8 0x2222222222222222222222222222222222222222222222222222222222222222))
                                        (.take (.drop .iden))) t1)) t7)
                                (.comp (.pair (.comp (.pair (.drop (.drop (.drop (.drop .iden)))) .iden)
                                      (.case (.pair (.comp .unit (.word 5 0x00000000))
                                          (.pair (.comp .unit (.word 5 0x00000001))
                                            (.comp .unit (.word 5 0x00000002))))
                                        (.pair (.comp .unit (.word 5 0x00000002))
                                          (.pair (.comp .unit (.word 5 0x00000003))
                                            (.comp .unit (.word 5 0x00000004)))))) .iden)
                                  (.comp (.pair (.comp (.pair (.take (.take .iden))
                                          (.drop (.drop (.drop (.take .iden)))))
                                        (.comp (.pair (.comp (.comp (.pair (.comp (.comp (.take .iden)
                                                      (.jet .outputScriptHash)) t0)
                                                  (.drop .iden))
                                                (.jet (.core .eq256)))
                                              (.jet (.core .verify))) .unit)
                                        (.drop .iden)))
                                      (.comp (.pair (.comp (.take (.take .iden)) t5) .iden)
                                        (.comp (.pair (.comp (.comp (.pair (.take (.take .iden))
                                                  (.comp .unit
                                                    (.word 8 0x3333333333333333333333333333333333333333333333333333333333333333)))
                                                (.jet (.core .eq256)))
                                              (.jet (.core .verify)))
                                            (.comp (.pair (.comp (.pair (.take (.drop .iden))
                                                    (.pair (.comp .unit (.word 6 0x000000000000000a))
                                                      (.drop (.drop (.drop (.drop (.drop (.take
                                                                  .iden))))))))
                                                  (.comp (.pair (.comp (.pair (.take .iden)
                                                          (.drop (.take .iden)))
                                                        (.jet (.core (.scalar (.divMod .w64))))) .iden)
                                                  (.comp (.pair (.comp (.comp (.pair (.take (.take
                                                                .iden))
                                                            (.drop (.drop (.drop .iden))))
                                                          (.jet (.core (.scalar (.eq .w64)))))
                                                        (.jet (.core .verify)))
                                                      (.comp (.pair (.comp (.comp (.pair (.take (.drop
                                                                    .iden))
                                                                (.comp .unit
                                                                  (.word 6 0x0000000000000000)))
                                                              (.jet (.core (.scalar (.eq .w64)))))
                                                            (.jet (.core .verify))) .unit)
                                                        (.drop .iden)))
                                                  (.drop .iden))))
                                                (.comp (.pair (.comp (.pair (.drop (.take (.drop (.take
                                                                .iden))))
                                                        (.pair (.comp .unit
                                                            (.word 8 0x1111111111111111111111111111111111111111111111111111111111111111))
                                                          (.drop (.drop (.drop (.drop (.drop (.take
                                                                      .iden)))))))) t6)
                                                    (.comp (.pair (.comp (.pair (.drop (.take (.drop
                                                                  (.drop .iden))))
                                                            (.pair (.comp .unit
                                                                (.word 8 0x2222222222222222222222222222222222222222222222222222222222222222))
                                                              (.drop (.drop (.take (.drop .iden))))))
                                                          t6) .unit)
                                                      (.drop .iden)))
                                                  (.drop .iden)))
                                              (.drop .iden)))
                                        (.drop .iden))))
                                  (.drop .iden))))
                              (.drop .iden)))
                          (.drop .iden)))
                    (.drop .iden)))))
              (.drop .iden))))
        (.drop .iden))))
      (.comp (.pair (.take .iden) .iden)
        (.case (.comp (.drop (.drop (.take .iden)))
            (.comp (.pair (.comp (.comp (.pair (.comp .unit (.jet .currentIndex))
                      (.comp .unit (.word 5 0x00000000)))
                    (.jet (.core (.scalar (.eq .w32)))))
                  (.jet (.core .verify)))
                (.comp (.pair (.comp (.comp .unit (.word 5 0x00000000)) t4) .iden)
                  (.comp (.pair (.comp (.comp (.pair (.take (.take .iden))
                            (.comp .unit
                              (.word 8 0x3333333333333333333333333333333333333333333333333333333333333333)))
                          (.jet (.core .eq256)))
                        (.jet (.core .verify)))
                      (.comp (.pair (.comp (.drop .iden) t8)
                          (.comp (.pair (.comp (.pair (.comp .unit (.word 5 0x00000000))
                                  (.pair (.comp .unit
                                      (.word 8 0x3333333333333333333333333333333333333333333333333333333333333333))
                                    (.take (.drop .iden)))) t6) .unit)
                            (.drop .iden)))
                        (.drop .iden)))
                  (.drop .iden))))
            (.drop .iden)))
          (.comp (.drop (.drop (.take .iden)))
            (.comp (.pair (.comp (.comp .unit (.word 5 0x6b49d200)) (.jet .checkLockTime))
                (.comp (.pair (.comp (.comp (.pair (.comp .unit (.jet .currentIndex))
                          (.comp .unit (.word 5 0x00000001)))
                        (.jet (.core (.scalar (.le .w32)))))
                      (.jet (.core .verify)))
                    (.comp (.pair (.comp (.comp .unit (.word 5 0x00000000))
                          (.comp (.comp .iden (.jet .inputScriptHash)) t0)) .iden)
                      (.comp (.pair (.comp (.comp (.pair (.comp (.comp .unit (.word 5 0x00000001))
                                  (.comp (.comp .iden (.jet .inputScriptHash)) t0))
                                (.take .iden))
                              (.jet (.core .eq256)))
                            (.jet (.core .verify)))
                          (.comp (.pair (.comp (.comp .unit (.word 5 0x00000000)) t4) .iden)
                            (.comp (.pair (.comp (.comp (.pair (.take (.take .iden))
                                      (.comp .unit
                                        (.word 8 0x1111111111111111111111111111111111111111111111111111111111111111)))
                                    (.jet (.core .eq256)))
                                  (.jet (.core .verify)))
                                (.comp (.pair (.comp (.comp .unit (.word 5 0x00000001)) t4) .iden)
                                  (.comp (.pair (.comp (.comp (.pair (.take (.take .iden))
                                            (.comp .unit
                                              (.word 8 0x2222222222222222222222222222222222222222222222222222222222222222)))
                                          (.jet (.core .eq256)))
                                        (.jet (.core .verify)))
                                      (.comp (.pair (.comp (.drop (.drop (.drop .iden))) t8)
                                          (.comp (.pair (.comp (.pair (.comp .unit (.word 5 0x00000000))
                                                  (.pair (.comp .unit
                                                      (.word 8 0x1111111111111111111111111111111111111111111111111111111111111111))
                                                    (.drop (.take (.drop .iden))))) t6)
                                              (.comp (.pair (.comp (.pair (.comp .unit
                                                        (.word 5 0x00000001))
                                                      (.pair (.comp .unit
                                                          (.word 8 0x2222222222222222222222222222222222222222222222222222222222222222))
                                                        (.take (.drop .iden)))) t6) .unit)
                                                (.drop .iden)))
                                            (.drop .iden)))
                                        (.drop .iden)))
                                  (.drop .iden))))
                            (.drop .iden))))
                      (.drop .iden))))
                  (.drop .iden)))
            (.drop .iden)))))))

theorem prog_agree (w : Witness) : Agree ElementsJet.jetRoot skel (prog w) := by
  repeat first
    | exact agree_t0
    | exact agree_t1
    | exact agree_t4
    | exact agree_t5
    | exact agree_t6
    | exact agree_t7
    | exact agree_t8
    | constructor

end Contracts.OptionOffer
