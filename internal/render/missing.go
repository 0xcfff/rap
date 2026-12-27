package render

import (
	"text/template"
	"text/template/parse"
)

// presentFunc is added after parsing, so templates cannot call it.
const presentFunc = "_rap_present"

// refuseMissing makes every action that prints a missing value fail instead of
// printing "<no value>". The option missingkey=error does not fit: it also
// fails where the value is only tested or has a default. So, as html/template
// does for escaping, this appends a function to each printing pipeline.
func refuseMissing(t *template.Template) {
	t.Funcs(template.FuncMap{presentFunc: func(expression string, v any) (any, error) {
		if v == nil {
			return nil, safeError(expression + " has no value")
		}
		return v, nil
	}})
	for _, t := range t.Templates() {
		if t.Tree != nil {
			guard(t.Tree, t.Root)
		}
	}
}

func guard(tree *parse.Tree, n parse.Node) {
	branch := func(b *parse.BranchNode) {
		guard(tree, b.List)
		if b.ElseList != nil {
			guard(tree, b.ElseList)
		}
	}
	switch n := n.(type) {
	case *parse.ListNode:
		for _, c := range n.Nodes {
			guard(tree, c)
		}
	case *parse.IfNode:
		branch(&n.BranchNode)
	case *parse.RangeNode:
		branch(&n.BranchNode)
	case *parse.WithNode:
		branch(&n.BranchNode)
	case *parse.ActionNode:
		if len(n.Pipe.Decl) > 0 {
			return // sets a variable and prints nothing
		}
		n.Pipe.Cmds = append(n.Pipe.Cmds, &parse.CommandNode{
			NodeType: parse.NodeCommand,
			Pos:      n.Pos,
			Args: []parse.Node{
				parse.NewIdentifier(presentFunc).SetTree(tree).SetPos(n.Pos),
				&parse.StringNode{NodeType: parse.NodeString, Pos: n.Pos, Text: n.Pipe.String()},
			},
		})
	}
}
