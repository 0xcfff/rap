package cli_test

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/0xcfff/rap/internal/gittest"
)

// The commands in README.md and docs/user-guides/ are run, page by page, in a
// copy of examples/ that has policies/ beside it, as in the repository. Rules
// for a page:
//
//   - A "console" block holds commands and what they print, on both streams. A
//     command starts with "$ "; a line that ends with \ goes on in the next.
//     In the output, a line "..." stands for any lines, and "..." inside a line
//     for any text. All blocks of a page are one shell session.
//   - Any other block whose first line is a comment with only a file name is
//     saved as that file. The name must be new.
//   - A "go" block must be part of example_test.go. Blocks without these
//     features, such as "sh", are not checked.
//
// The repository github.com/acme/infra has the tag v1.2.0, the policies of
// examples/ in access/policies/ and the templates beside that.
var _ = Describe("pages for users", Ordered, func() {
	var programs string
	BeforeAll(func() {
		programs = GinkgoT().TempDir()
		for _, pkg := range []string{"github.com/0xcfff/rap/cmd/rap", "filippo.io/age/cmd/age-keygen"} {
			out, err := exec.Command("go", "build", "-o", programs, pkg).CombinedOutput()
			Expect(err).NotTo(HaveOccurred(), "%s", out)
		}
	})

	root := filepath.Join("..", "..")
	pages, err := filepath.Glob(filepath.Join(root, "docs", "user-guides", "*.md"))
	if err != nil || len(pages) == 0 {
		panic("no pages in docs/user-guides")
	}
	for _, page := range append(pages, filepath.Join(root, "README.md")) {
		It("shows in "+filepath.Base(page)+" what the commands print", func() {
			blocks := codeBlocks(read(page))
			library := withoutIndent(read(filepath.Join(root, "example_test.go")))

			server := gittest.NewServer()
			server.Setenv()
			infra := server.Repository("github.com/acme/infra")
			Expect(os.CopyFS(filepath.Join(infra.Dir, "access"), os.DirFS(filepath.Join(root, "examples")))).To(Succeed())
			infra.Commit(nil)
			infra.Git("tag", "v1.2.0")

			dir := GinkgoT().TempDir()
			for _, name := range []string{"examples", "policies"} {
				Expect(os.CopyFS(filepath.Join(dir, name), os.DirFS(filepath.Join(root, name)))).To(Succeed())
			}
			GinkgoT().Setenv("PATH", programs+string(os.PathListSeparator)+os.Getenv("PATH"))
			GinkgoT().Chdir(filepath.Join(dir, "examples"))

			var commands []shown
			for _, b := range blocks {
				switch name := fileOf(b); {
				case b.language == "console":
					commands = append(commands, commandsOf(b)...)
				case b.language == "go":
					Expect(library).To(ContainSubstring(withoutIndent(b.text)), "line %d", b.line)
				case name != "":
					Expect(name).NotTo(BeAnExistingFile(), "line %d", b.line)
					Expect(os.WriteFile(name, []byte(b.text), 0o644)).To(Succeed())
				}
			}
			for i, printed := range session(commands) {
				c := commands[i]
				Expect(printed).To(MatchRegexp(c.pattern()), "line %d: %s\nThe page shows:\n%s", c.line, c.command, c.output)
			}
		})
	}
})

type block struct {
	line           int
	language, text string
}

// codeBlocks returns the fenced blocks of a page.
func codeBlocks(page string) []block {
	GinkgoHelper()
	var (
		blocks []block
		open   *block
		n      int
	)
	for line := range strings.Lines(page) {
		n++
		fence, isFence := strings.CutPrefix(strings.TrimSpace(line), "```")
		switch {
		case isFence && open == nil:
			open = &block{line: n, language: fence}
		case isFence:
			blocks, open = append(blocks, *open), nil
		case open != nil:
			open.text += line
		}
	}
	Expect(open).To(BeNil(), "a block has no end")
	return blocks
}

var fileComment = regexp.MustCompile(`^(?:# |\{\{- /\* )([\w./-]+\.\w+)(?: \*/ -\}\})?\n`)

// fileOf returns the name of the file that the block shows, or "".
func fileOf(b block) string {
	if m := fileComment.FindStringSubmatch(b.text); m != nil {
		return m[1]
	}
	return ""
}

// shown is a command in a page with the output that the page shows.
type shown struct {
	line            int
	command, output string
}

func commandsOf(b block) []shown {
	GinkgoHelper()
	var (
		r    []shown
		goOn bool
		n    = b.line
	)
	for line := range strings.Lines(b.text) {
		n++
		command, isCommand := strings.CutPrefix(line, "$ ")
		switch {
		case goOn:
			r[len(r)-1].command += line
		case isCommand:
			r = append(r, shown{line: n, command: command})
		default:
			Expect(r).NotTo(BeEmpty(), "line %d: output without a command", n)
			r[len(r)-1].output += line
			continue
		}
		goOn = strings.HasSuffix(line, "\\\n")
	}
	return r
}

func (s shown) pattern() string {
	p := regexp.QuoteMeta(s.output)
	p = regexp.MustCompile(`(?m)^\\\.\\\.\\\.\n`).ReplaceAllLiteralString(p, `(?:.*\n)*`)
	return `^` + strings.ReplaceAll(p, `\.\.\.`, `.*`) + `$`
}

// session runs the commands in one shell and returns what each has printed.
func session(commands []shown) []string {
	GinkgoHelper()
	const end = "=== end of a command ==="
	script := "exec 2>&1\n"
	for _, c := range commands {
		// The next command can ask for $?.
		script += fmt.Sprintf("%scode=$?; echo '%s'; (exit $code)\n", c.command, end)
	}
	cmd := exec.Command("sh", "-c", script+"exit 0\n")
	out, err := cmd.Output()
	Expect(err).NotTo(HaveOccurred())
	printed := strings.Split(string(out), end+"\n")
	Expect(printed).To(HaveLen(len(commands)+1), "%s", out)
	return printed[:len(commands)]
}

func withoutIndent(text string) string {
	return regexp.MustCompile(`(?m)^[\t ]+`).ReplaceAllString(text, "")
}
