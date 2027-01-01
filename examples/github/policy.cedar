// An agent that triages issues in one GitHub repository. Replace YOUR-NAME and
// YOUR-TEST-REPO (they appear once each). Every policy needs a unique @id.

// Reading is free.
@id("read_issues")
permit (principal in Role::"triage", action in [Action::"call", Action::"call_unattended"], resource)
when { resource == Tool::"github/list_issues" || resource == Tool::"github/issue_read" };

// Anything others will see needs a person, every time.
@id("comments_need_approval")
permit (principal in Role::"triage", action == Action::"call", resource == Tool::"github/add_issue_comment");

@id("new_issues_need_approval")
permit (principal in Role::"triage", action == Action::"call", resource == Tool::"github/issue_write")
when { context.args.method == "create" };

// Editing, closing or reopening an issue is never allowed, even with approval.
@id("never_change_an_issue")
forbid (principal, action, resource == Tool::"github/issue_write")
unless { context.args.method == "create" };

// No call leaves this repository, whatever the token could reach.
@id("only_this_repository")
forbid (principal, action, resource in Server::"github")
unless { context.args.owner == "YOUR-NAME" && context.args.repo == "YOUR-TEST-REPO" };
