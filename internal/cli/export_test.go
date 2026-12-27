package cli

// Unexported functions for the specs in cli_test. No finished command takes
// both flags and positional arguments yet, so Run cannot show how they mix.
var (
	NewFlags   = newFlags
	ParseFlags = parseFlags
)
