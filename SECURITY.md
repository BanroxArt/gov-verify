# Security

Report a vulnerability privately through GitHub's "Report a vulnerability" button on this repository (Security tab). Please do not open a public issue for it.

In scope: the govverify package, its CLI, the agency list and the examples. Out of scope: the CISA registry data and the sites being checked.

Things worth a private report:

- A URL that a current browser opens on a non-.gov host but gov-verify reads as a listed .gov domain.
- A look-alike of a listed .gov domain or portal that comes back `consistent`.
- A saved page or message that makes the parser hang or use unbounded memory.
