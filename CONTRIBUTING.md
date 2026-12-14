# Contributing

This guide covers three ways to contribute: open an issue, comment on an existing issue, or open a pull request.

## <a href="#scope" id="scope" name="scope">Scope</a>

urlfilter is a pure Go library that implements the AdGuard filtering rules syntax.  It does not open network connections, run as a service, or provide a user interface.  The applications that use it decide where the rules come from and how the results are applied to traffic or pages.

Problems with the contents of a particular filter list are out of scope: the lists are maintained separately from this library.

> [!IMPORTANT]
> If you believe you have found a security vulnerability, please don’t open a public issue for it.  See [SECURITY.md][security] for how to report it privately.

[security]: SECURITY.md

## <a href="#general" id="general" name="general">General recommendations</a>

- **React with :+1: on the issue instead of posting “+1” or “this”.**  We count reactions to see how much support an issue has.

- **Follow the pull request template.**  It asks for the data we need to review the change.

- **Write the title of your issue or pull request in English.**  An English title helps people and bots find duplicates.  The body can be in any language.

## <a href="#issues" id="issues" name="issues">Issues</a>

### <a href="#issues-search" id="issues-search" name="issues-search">Step 1. Search first</a>

**Search the existing issues first: your problem may already be reported.**  If you find it, react with :+1: to that issue instead of opening a new one.

If you have a question about using urlfilter, open an issue and describe what you are trying to do.

### <a href="#issues-details" id="issues-details" name="issues-details">Step 2. Include the details we need</a>

To fix a problem, we first need to reproduce it.  A useful report includes:

- the urlfilter version or commit that you use;
- the smallest rule, or the smallest fragment of the filter list, that triggers the problem;
- the URL that the rule is matched against;
- what you expected to happen and what happened instead;
- a stack trace or logs, if the problem is a panic or an error.

> [!NOTE]
> We may close issues that do not include the data needed to reproduce the problem.

### <a href="#issues-review" id="issues-review" name="issues-review">Step 3. Review before submitting</a>

Check that the title is in English and the report has all the necessary information.

## <a href="#pr" id="pr" name="pr">Pull requests</a>

### <a href="#pr-search" id="pr-search" name="pr-search">Step 1. Search first</a>

Search the existing issues and pull requests first.  Other contributors may already be working on the same change, and maintainers may have rejected a similar one before.

### <a href="#pr-issue" id="pr-issue" name="pr-issue">Step 2. Create an issue to discuss your change</a>

Wait for a maintainer to approve the change before you write code.  We review only the changes we have agreed on in advance, so you do not spend time on work we cannot use.

Because of a recent increase in low-effort and AI-generated (“vibe-coded”) pull requests, we cannot review contributions that were not discussed first.

> [!IMPORTANT]
> We may close a pull request without a detailed review if we did not agree on the change in an issue first, or if it falls outside the scope above.
>
> If the same person keeps sending changes without discussing them first, we may limit their open pull requests or block them from opening issues and pull requests in our repositories.

### <a href="#pr-tmpl" id="pr-tmpl" name="pr-tmpl">Step 3. Use the template and the code guidelines</a>

The pull request template asks for a link to the issue where your change was approved (`Closes #NNNN.`) and a short description of how the change works.  We also have a set of [code guidelines][hacking] that we expect the code to follow.  Please make sure you follow them.

[hacking]: https://github.com/AdguardTeam/CodeGuidelines

### <a href="#pr-review" id="pr-review" name="pr-review">Step 4. Check code style and tests</a>

Make sure that the code passes linters and tests by running `make go-check`.  A bug fix or a new behavior should come with a test that fails without the change.

A manual test is often required.  We continue to improve our test suites, but they do not cover everything yet.  For rule matching, the smallest rule and URL that show the difference between the old and the new behavior help.
