package render

import (
	"reflect"
	"slices"
	"text/template"
	"text/template/parse"
)

// The functions that refuseMissing puts into a template. They are added after
// parsing, so the text of a template cannot call them.
const (
	presentFunc = "_rap_present"
	foundFunc   = "_rap_found"
	indexFunc   = "_rap_index"
	getFunc     = "_rap_get"
)

// These functions can handle a missing value, so they get it as nil.
var (
	// choosers return one of their arguments. What they return is checked.
	choosers = []string{"default", "coalesce", "and", "or", "ternary"}
	// testers only look at their arguments.
	testers = []string{
		"empty", "all", "any", "not", "eq", "ne", "deepEqual", "has", "hasKey", "dig", "pluck",
		"kindOf", "kindIs", "typeOf", "typeIs", "typeIsLike",
	}
)

// refuseMissing makes the use of a value that does not exist an error: text/template
// would print "<no value>", and functions such as quote and toYaml an empty
// text or null. It stays possible to test for a value with if, with and range,
// and to replace it with functions such as default.
//
// The option missingkey=error does not fit: it fails in those cases too. So, as
// html/template does for escaping, this adds functions to the parsed template.
// They see the difference between a missing key and one that is null, which is
// an error only where it would be printed.
func refuseMissing(t *template.Template) {
	t.Funcs(template.FuncMap{presentFunc: presentValue, foundFunc: found, indexFunc: index, getFunc: get})
	for _, t := range t.Templates() {
		if t.Tree != nil {
			guard(t.Root)
		}
	}
}

// guard rewrites the statements in n.
func guard(n parse.Node) {
	branch := func(b *parse.BranchNode) {
		guard(b.List)
		if b.ElseList != nil {
			guard(b.ElseList)
		}
	}
	switch n := n.(type) {
	case *parse.ListNode:
		for _, c := range n.Nodes {
			guard(c)
		}
	case *parse.IfNode: // its condition is never printed
		branch(&n.BranchNode)
	case *parse.RangeNode:
		guardPipe(n.Pipe, false)
		branch(&n.BranchNode)
	case *parse.WithNode:
		guardPipe(n.Pipe, false)
		branch(&n.BranchNode)
	case *parse.TemplateNode:
		if n.Pipe != nil {
			guardPipe(n.Pipe, true)
		}
	case *parse.ActionNode:
		text := n.Pipe.String()
		guardPipe(n.Pipe, true)
		if len(n.Pipe.Decl) == 0 { // otherwise it prints nothing
			n.Pipe.Cmds = append(n.Pipe.Cmds, call(n.Pos, presentFunc, text))
		}
	}
}

// guardPipe rewrites a pipeline. strict says that its result must not be
// missing.
func guardPipe(p *parse.PipeNode, strict bool) {
	var cmds []*parse.CommandNode
	for i, c := range p.Cmds {
		strict := strict
		if i+1 < len(p.Cmds) { // the result is an argument of the next command
			strict = strictArguments(p.Cmds[i+1], strict)
		}
		text := c.String()
		guardCommand(c, text, strict)
		cmds = append(cmds, c)
		if strict && slices.Contains(choosers, function(c)) {
			cmds = append(cmds, call(c.Pos, presentFunc, text))
		}
	}
	p.Cmds = cmds
}

// guardCommand rewrites one command of a pipeline.
func guardCommand(c *parse.CommandNode, text string, strict bool) {
	if len(c.Args) == 1 {
		c.Args[0] = guardValue(c.Args[0], strict)
		return
	}
	arguments := strictArguments(c, strict)
	for i, a := range c.Args[1:] {
		c.Args[i+1] = guardValue(a, arguments)
	}
	if name := function(c); strict && (name == "index" || name == "get") {
		c.Args = slices.Concat(call(c.Pos, "_rap_"+name, text).Args, c.Args[1:])
	}
}

// strictArguments reports whether the arguments of c must not be missing.
// strict is that for its result.
func strictArguments(c *parse.CommandNode, strict bool) bool {
	switch name := function(c); {
	case name == "index", name == "get":
		return strict
	default:
		return !slices.Contains(choosers, name) && !slices.Contains(testers, name)
	}
}

// function returns the name of the function that c calls, or "".
func function(c *parse.CommandNode) string {
	if n, ok := c.Args[0].(*parse.IdentifierNode); ok {
		return n.Ident
	}
	return ""
}

// guardValue returns what to use instead of the value n: for a field such as
// .a.b a call that fails if .a has no b.
func guardValue(n parse.Node, strict bool) parse.Node {
	var (
		parent parse.Node
		path   []string
	)
	switch n := n.(type) {
	case *parse.PipeNode:
		guardPipe(n, strict)
		return n
	case *parse.FieldNode: // .a.b
		path = n.Ident
		parent = &parse.DotNode{NodeType: parse.NodeDot, Pos: n.Pos}
		if len(path) > 1 {
			parent = &parse.FieldNode{NodeType: parse.NodeField, Pos: n.Pos, Ident: path[:len(path)-1]}
		}
	case *parse.VariableNode: // $a.b; the variable itself was checked when it was set
		path = n.Ident[1:]
		parent = &parse.VariableNode{NodeType: parse.NodeVariable, Pos: n.Pos, Ident: n.Ident[: len(n.Ident)-1 : len(n.Ident)-1]}
	case *parse.ChainNode: // (...).a.b
		text := n.String()
		if p, ok := n.Node.(*parse.PipeNode); ok {
			guardPipe(p, true)
		}
		path = n.Field
		parent = n.Node
		if len(path) > 1 {
			parent = &parse.ChainNode{NodeType: parse.NodeChain, Pos: n.Pos, Node: n.Node, Field: path[:len(path)-1]}
		}
		return foundNode(n, text, parent, path, strict)
	}
	return foundNode(n, n.String(), parent, path, strict)
}

func foundNode(n parse.Node, text string, parent parse.Node, path []string, strict bool) parse.Node {
	if !strict || len(path) == 0 {
		return n
	}
	pos := n.Position()
	c := call(pos, foundFunc, text)
	c.Args = append(c.Args, n, parent, stringNode(pos, path[len(path)-1]))
	return &parse.PipeNode{NodeType: parse.NodePipe, Pos: pos, Cmds: []*parse.CommandNode{c}}
}

// call returns a command that calls name. text is its first argument: what
// errors show, which is only what the template says.
func call(pos parse.Pos, name, text string) *parse.CommandNode {
	return &parse.CommandNode{
		NodeType: parse.NodeCommand,
		Pos:      pos,
		Args:     []parse.Node{parse.NewIdentifier(name).SetPos(pos), stringNode(pos, text)},
	}
}

func stringNode(pos parse.Pos, text string) *parse.StringNode {
	return &parse.StringNode{NodeType: parse.NodeString, Pos: pos, Text: text}
}

func missing(text string) error { return safeError(text + " has no value") }

// presentValue returns v, which must not be nil.
func presentValue(text string, v any) (any, error) {
	if v == nil {
		return nil, missing(text)
	}
	return v, nil
}

// found returns v, the field name of parent. It fails if there is none.
func found(text string, v, parent any, name string) (any, error) {
	if v == nil {
		if m, ok := parent.(map[string]any); ok {
			return get(text, m, name)
		}
		return nil, missing(text)
	}
	return v, nil
}

// get is the function get, but fails if there is no such key.
func get(text string, m map[string]any, key string) (any, error) {
	v, ok := m[key]
	if !ok {
		return nil, missing(text)
	}
	return v, nil
}

// index is the function index, but fails if a map has no such key.
func index(text string, item any, keys ...any) (any, error) {
	for _, key := range keys {
		v, k := reflect.ValueOf(item), reflect.ValueOf(key)
		switch v.Kind() {
		case reflect.Invalid:
			return nil, missing(text)
		case reflect.Map:
			if !k.IsValid() || !k.Type().AssignableTo(v.Type().Key()) {
				return nil, safeError(text + " has a key of the wrong type")
			}
			e := v.MapIndex(k)
			if !e.IsValid() {
				return nil, missing(text)
			}
			item = e.Interface()
		case reflect.Slice, reflect.Array, reflect.String:
			if !k.CanInt() || k.Int() < 0 || k.Int() >= int64(v.Len()) {
				return nil, safeError(text + " is outside of the list or text")
			}
			item = v.Index(int(k.Int())).Interface()
		default:
			return nil, safeError(text + " looks into something that is no list or map")
		}
	}
	return item, nil
}
