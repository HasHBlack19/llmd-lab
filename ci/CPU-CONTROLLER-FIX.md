# CPU controller regression

The first bounded acceptance run 46375876606 stopped before opening a terminal at `NO-GO: slice controller cpu`.

Regression run 46376821652 reproduced the missing controller with the original slice on the pinned Ubuntu KVM guest. Explicit `CPUWeight=100` enabled cpu in the parent subtree and made cpu available to the LLMD slice. A fixed sleep child verified cpu.max=50000 100000, memory.max=134217728, memory.swap.max=0 and pids.max=16. The slice was removed after shutdown.

This change preserves all existing checks and limits. It does not certify the real terminal path.

The original ASTRA-03 scripts and source manifest are historical and remain unmodified. Before another real trial, prepare a newly pinned source manifest and installation/acceptance evidence for the changed slice. Do not reuse the old manifest or claim the original source commit is unchanged. No new real trial is authorized by this commit.
