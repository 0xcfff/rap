package policy

import (
	"text/template/parse"

	"github.com/0xcfff/rap/internal/diag"
)

const onlyAllowed = "not a valid expression: only {{ .name }}, {{ .id }} and var are allowed"

// expressions reads the strings of one policy and notes the variables that
// they open for the next level.
type expressions struct {
	parent *level
	used   map[string]origin // {{ .name }}
	passed map[string]origin // {{ var "name" }}
	// inDefault is set while a default is read.
	inDefault bool
}

// parse reads a string. It accepts a few shapes of the syntax tree and refuses
// everything else, so that a new template function or statement in Go does not
// become part of the format.
func (e *expressions) parse(o origin, s string) (*value, error) {
	// The tree is named after the text, which is longer than any name that a
	// "define" in it can have: a defined template cannot replace the tree.
	tree := parse.New(s)
	tree.Mode = parse.SkipFuncCheck
	set := map[string]*parse.Tree{}
	// The parser's message can quote the text, and so a misplaced secret.
	if _, err := tree.Parse(s, "", "", set); err != nil {
		return nil, o.errorf(onlyAllowed)
	}
	for _, t := range set {
		if t != tree {
			return nil, o.errorf(onlyAllowed)
		}
	}
	var parts []*value
	for _, n := range tree.Root.Nodes {
		var (
			part *value
			err  error
		)
		switch n := n.(type) {
		case *parse.TextNode:
			part = &value{origin: o, scalar: string(n.Text), written: true}
		case *parse.ActionNode:
			part, err = e.action(o, n.Pipe)
		default:
			err = o.errorf(onlyAllowed)
		}
		if err != nil {
			return nil, err
		}
		parts = append(parts, part)
	}
	if len(parts) == 1 {
		return parts[0], nil
	}
	for _, p := range parts {
		if p.kind == array || p.kind == object { // from a parent's default
			return nil, o.errorf("%s cannot be part of a text", withArticle(p.typeOf(nil)))
		}
	}
	return joinText(&value{origin: o, written: true}, parts), nil
}

func (e *expressions) action(o origin, pipe *parse.PipeNode) (*value, error) {
	args := command(pipe)
	if name, ok := varCall(args); ok {
		return e.passOn(o, name)
	}
	if len(args) == 1 {
		switch n := args[0].(type) {
		case *parse.FieldNode:
			if len(n.Ident) == 1 {
				return e.variable(o, n.Ident[0])
			}
		case *parse.ChainNode:
			inner, ok := n.Node.(*parse.PipeNode)
			if !ok || len(n.Field) != 1 || n.Field[0] != "default" {
				break
			}
			if name, ok := varCall(command(inner)); ok {
				return e.parentDefault(o, name)
			}
		}
	}
	return nil, o.errorf(onlyAllowed)
}

// command returns the words of a pipeline that is one plain command.
func command(pipe *parse.PipeNode) []parse.Node {
	if len(pipe.Decl) > 0 || len(pipe.Cmds) != 1 {
		return nil
	}
	return pipe.Cmds[0].Args
}

// varCall recognizes: var "name".
func varCall(args []parse.Node) (name string, ok bool) {
	if len(args) != 2 {
		return "", false
	}
	f, isFunc := args[0].(*parse.IdentifierNode)
	s, isString := args[1].(*parse.StringNode)
	if !isFunc || !isString || f.Ident != "var" {
		return "", false
	}
	return s.Text, true
}

func (e *expressions) variable(o origin, name string) (*value, error) {
	if name != idName {
		if e.inDefault {
			return nil, o.errorf("a default cannot use other variables, only {{ .id }} and {{ (var \"name\").default }}")
		}
		if _, ok := e.used[name]; !ok {
			e.used[name] = o
		}
	}
	return &value{origin: o, kind: reference, name: name}, nil
}

func (e *expressions) passOn(o origin, name string) (*value, error) {
	if e.inDefault {
		return nil, o.errorf("a default cannot pass on a variable, only read {{ (var \"name\").default }}")
	}
	if e.parent.vars[name] == nil {
		return nil, e.unknown(o, name)
	}
	if _, ok := e.passed[name]; !ok {
		e.passed[name] = o
	}
	return &value{origin: o, kind: reference, name: name}, nil
}

// unknown reports a name in var. It shows only what looks like one.
func (e *expressions) unknown(o origin, name string) error {
	if !diag.IsName(name) {
		return o.errorf("var: %s", e.parent.missing(name))
	}
	return o.errorf("var %q: %s", name, e.parent.missing(name))
}

func (e *expressions) parentDefault(o origin, name string) (*value, error) {
	v := e.parent.vars[name]
	if v == nil {
		return nil, e.unknown(o, name)
	}
	if v.fallback == nil {
		return nil, o.errorf("var %q has no default", name)
	}
	r := *v.fallback
	r.secret = r.secret || v.Secret
	return &r, nil
}
