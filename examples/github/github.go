// Package github holds the example for GitHub's MCP server that `warden init --template
// github` fills in: a policy for triaging one repository's issues, and a reference to
// where the token comes from.
package github

import (
	_ "embed"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// Server is the name policies and pins know GitHub's server by.
const Server = "github"

// Role is the role the policy gives its permissions to.
const Role = "triage"

// Taint labels everything read from GitHub, where anyone may have written it.
const Taint = "external"

// Tools are the only tools the server is asked to offer.
var Tools = []string{"list_issues", "issue_read", "add_issue_comment", "issue_write"}

//go:embed policy.cedar
var policy string

// Broker says that the token comes from WARDEN_SECRET_GITHUB. It holds no token.
//
//go:embed broker.json
var Broker []byte

var (
	ownerPattern = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,38}[A-Za-z0-9])?$`)
	repoPattern  = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)
)

// ParseRepo splits "owner/name", accepting only what GitHub allows in them. Nothing it
// accepts can end a string in the policy.
func ParseRepo(s string) (owner, name string, err error) {
	owner, name, _ = strings.Cut(s, "/")
	if !ownerPattern.MatchString(owner) || !repoPattern.MatchString(name) || name == "." || name == ".." {
		return "", "", fmt.Errorf("%q is not a repository; write it as owner/name", s)
	}
	return owner, name, nil
}

// Policy is the policy for one repository.
func Policy(owner, name string) (string, error) {
	if _, _, err := ParseRepo(owner + "/" + name); err != nil {
		return "", err
	}
	const ownerMark, nameMark = `"YOUR-NAME"`, `"YOUR-TEST-REPO"`
	_, body, ok := strings.Cut(policy, "\n\n") // the heading says to replace the names
	if !ok || strings.Count(body, ownerMark) != 1 || strings.Count(body, nameMark) != 1 {
		return "", errors.New("the example policy should name the repository once")
	}
	return "// An agent that triages issues in " + owner + "/" + name + ", and nowhere else. Every policy needs\n" +
		"// a unique @id.\n\n" +
		strings.NewReplacer(ownerMark, `"`+owner+`"`, nameMark, `"`+name+`"`).Replace(body), nil
}

// Command runs GitHub's server, at program, with only Tools.
func Command(program string) []string {
	return []string{program, "stdio", "--toolsets", "", "--tools", strings.Join(Tools, ",")}
}
