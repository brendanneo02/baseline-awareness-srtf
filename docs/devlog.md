# Current limitations of BAC Example

## limitation: the current schema assumes a single request reproduces the vulnerability,  but broken access control usually needs a session context (you have to be logged in as a specific user first).

## The first option is to add an optional preconditions field to the schema (for example, an authentication step that must run before the detection request). 

## The second option is to scope your initial prototype to vulnerabilities that a single request can reproduce, and handle session-dependent cases in a later iteration (which aligns with the minimum-viable-configuration fallback in Risk R1).


# Initial tests of Nuclei parser test
## The first scan showed a total of 16 scans, and only 2 are actual scans. This is because ZAP baseline scan is passive so the results are mostly HTTP hygiene issues rather than actual injectable vulnerability. Additionally there is also the issue of the same IDs but different findings, this is due to my function that builds the ID from target + vulnerability_class + endpoint. This IDs would collide and would make it harder to understand in the future.


# Adding two more outputs
## The regression engine was implemented with five classifications rather than the three named in CP1 (new_vulnerability, security_regression, persistent_fix). Two additional outcomes — still_open and disappeared — were added during implementation to explicitly name real situations the three-way scheme did not cover: a known unfixed vulnerability that remains present, and a previously open vulnerability not detected in the current scan. Naming these cases explicitly prevents mislabelling and makes the engine’s behaviour fully defined over all inputs.

# Completion of stage 2
## Stage 2 complete. All four components (fingerprint generator, baseline store, regression validation engine, reporting) are built, unit-tested (18 tests passing), and connected. The full pipeline was demonstrated end to end: a baseline was established, one finding was marked remediated, a re-scan reintroduced it, and the framework correctly classified it as a security regression rather than a new vulnerability, producing a regression-aware report. This is the first working demonstration of the baseline-aware concept in code. However the output results in this stage are artificial (means its fed the same scans again), this actual results with real scans will be implemented during Stage 4