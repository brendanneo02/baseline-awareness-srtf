# Current limitations of BAC Example

## limitation: the current schema assumes a single request reproduces the vulnerability,  but broken access control usually needs a session context (you have to be logged in as a specific user first).

## The first option is to add an optional preconditions field to the schema (for example, an authentication step that must run before the detection request). 

## The second option is to scope your initial prototype to vulnerabilities that a single request can reproduce, and handle session-dependent cases in a later iteration (which aligns with the minimum-viable-configuration fallback in Risk R1).