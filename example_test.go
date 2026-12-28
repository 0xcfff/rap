package rap_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"os"

	"filippo.io/age"

	"github.com/0xcfff/rap"
)

// madeUp stands for the environment, so that the examples need no variables.
func madeUp(name string) (string, bool) {
	values := map[string]string{"CRM_DATABASE_PASSWORD": "made-up/password"}
	value, ok := values[name]
	return value, ok
}

// Fill a template with the bindings of a file.
func Example() {
	ctx := context.Background()
	engine, err := rap.New(rap.Options{LookupEnv: madeUp})
	if err != nil {
		log.Fatal(err)
	}
	files, err := engine.LoadBindings([]string{"examples/database.yaml"})
	if err != nil {
		log.Fatal(err)
	}
	bindings, err := engine.Resolve(ctx, files, rap.ReadSecrets)
	if err != nil {
		log.Fatal(err)
	}
	result, err := engine.Render(ctx, "examples/database.env.tmpl", bindings, nil)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Print(string(result))
	// Output:
	// DATABASE_URL=postgres://crm-agent:made-up%2Fpassword@db.example.com:5432/crm?sslmode=verify-full
}

// Use the resolved values without a template. Printing a Parameter hides a
// secret; its Value is the secret itself.
func ExampleEngine_Resolve() {
	engine, err := rap.New(rap.Options{LookupEnv: madeUp})
	if err != nil {
		log.Fatal(err)
	}
	files, err := engine.LoadBindings([]string{"examples/database.yaml"})
	if err != nil {
		log.Fatal(err)
	}
	bindings, err := engine.Resolve(context.Background(), files, rap.ReadSecrets)
	if err != nil {
		log.Fatal(err)
	}
	for _, b := range bindings {
		fmt.Println(b.ID, b.Policy)
		for _, p := range b.Parameters {
			fmt.Println(" ", p)
		}
	}
	// Output:
	// crm-database core.db.postgres
	//   database=crm
	//   host=db.example.com
	//   password=<secret>
	//   port=5432
	//   sslmode=verify-full
	//   username=crm-agent
}

// Find out which file and field a problem is in.
func ExampleError() {
	engine, err := rap.New(rap.Options{LookupEnv: func(string) (string, bool) { return "", false }})
	if err != nil {
		log.Fatal(err)
	}
	files, err := engine.LoadBindings([]string{"examples/database.yaml"})
	if err != nil {
		log.Fatal(err)
	}
	_, err = engine.Resolve(context.Background(), files, rap.ReadSecrets)
	var problem *rap.Error
	if errors.As(err, &problem) {
		fmt.Println(problem.File, problem.Line)
		fmt.Println(problem.Field)
		fmt.Println(problem.Reason)
	}
	// Output:
	// examples/database.yaml 7
	// parameters.password
	// env://CRM_DATABASE_PASSWORD: the environment variable is not set
}

// Accept a secret in the parameters of the first binding, here a user name that
// is the same as the password, and in no other place that everyone can read.
func ExampleSealOptions_onRisk() {
	engine, err := rap.New(rap.Options{LookupEnv: func(string) (string, bool) { return "crm-agent", true }})
	if err != nil {
		log.Fatal(err)
	}
	key, err := age.GenerateHybridIdentity()
	if err != nil {
		log.Fatal(err)
	}
	files, err := engine.LoadBindings([]string{"examples/database.yaml"})
	if err != nil {
		log.Fatal(err)
	}
	options := rap.SealOptions{
		Recipients: []string{key.Recipient().String()},
		OnRisk: func(risk error) bool {
			fmt.Println(risk)
			var readable *rap.ReadableSecretError
			return errors.As(risk, &readable) && readable.Field == "bindings[0].parameters"
		},
	}
	_, err = engine.Seal(context.Background(), files, options)
	fmt.Println("accepted:", err == nil)

	options.Metadata = map[string]string{"owner": "crm-agent"}
	_, err = engine.Seal(context.Background(), files, options)
	var readable *rap.ReadableSecretError
	fmt.Println("refused:", errors.As(err, &readable), readable.Field)
	// Output:
	// examples/database.yaml:7: parameters.password: the secret is also in bindings[0].parameters of the profile, where everyone can read it
	// accepted: true
	// examples/database.yaml:7: parameters.password: the secret is also in metadata of the profile, where everyone can read it
	// examples/database.yaml:7: parameters.password: the secret is also in bindings[0].parameters of the profile, where everyone can read it
	// refused: true metadata
}

// Seal bindings for a recipient, who opens the profile and fills a template.
func ExampleEngine_Seal() {
	ctx := context.Background()
	key, err := age.GenerateHybridIdentity()
	if err != nil {
		log.Fatal(err)
	}

	engine, err := rap.New(rap.Options{LookupEnv: madeUp})
	if err != nil {
		log.Fatal(err)
	}
	files, err := engine.LoadBindings([]string{"examples/database.yaml"})
	if err != nil {
		log.Fatal(err)
	}
	sealed, err := engine.Seal(ctx, files, rap.SealOptions{
		Recipients: []string{key.Recipient().String()},
	})
	if err != nil {
		log.Fatal(err)
	}

	// The recipient has the private key in a file already.
	keyFile, err := os.CreateTemp("", "example-*.key")
	if err != nil {
		log.Fatal(err)
	}
	defer os.Remove(keyFile.Name())
	fmt.Fprintln(keyFile, key)
	if err := keyFile.Close(); err != nil {
		log.Fatal(err)
	}

	profile, err := rap.Unseal(ctx, []rap.ProfileFile{{Name: "crm.profile.yaml", Data: sealed}},
		rap.UnsealOptions{PrivateKeyFile: keyFile.Name()})
	if err != nil {
		log.Fatal(err)
	}
	bindings, err := rap.ResolveProfile(ctx, rap.ProfileFile{Name: "crm.profile.yaml", Data: profile}, rap.ReadSecrets)
	if err != nil {
		log.Fatal(err)
	}
	result, err := engine.Render(ctx, "examples/database.env.tmpl", bindings, nil)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Print(string(result))
	// Output:
	// DATABASE_URL=postgres://crm-agent:made-up%2Fpassword@db.example.com:5432/crm?sslmode=verify-full
}

// Make bindings in code, with the secret itself, and send them in a sealed
// profile. The recipient opens it and fills a template.
func ExampleBinding() {
	ctx := context.Background()
	engine, err := rap.New(rap.Options{})
	if err != nil {
		log.Fatal(err)
	}
	password := "made-up/password" // from your own secret store
	bindings := []rap.Binding{{
		ID:     "crm-database",
		Policy: "./policies/crm-database.yaml",
		Dir:    "examples", // where the path of the policy starts
		Parameters: map[string]any{
			"username": "crm-agent",
			"password": rap.Secret(password),
		},
		Metadata: map[string]any{"envName": "DATABASE_URL"},
	}}

	key, keyFile := newKey()
	defer os.Remove(keyFile)
	sealed, err := engine.Seal(ctx, bindings, rap.SealOptions{Recipients: []string{key}})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("readable:", bytes.Contains(sealed, []byte(password)))

	profile, err := rap.Unseal(ctx, []rap.ProfileFile{{Name: "crm.profile.yaml", Data: sealed}},
		rap.UnsealOptions{PrivateKeyFile: keyFile})
	if err != nil {
		log.Fatal(err)
	}
	received, err := rap.ResolveProfile(ctx, rap.ProfileFile{Name: "crm.profile.yaml", Data: profile}, rap.ReadSecrets)
	if err != nil {
		log.Fatal(err)
	}
	result, err := engine.Render(ctx, "examples/database.env.tmpl", received, nil)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Print(string(result))
	// Output:
	// readable: false
	// DATABASE_URL=postgres://crm-agent:made-up%2Fpassword@db.example.com:5432/crm?sslmode=verify-full
}

// One party gives the user name and leaves the password open. A second party
// adds it, without a private key.
func ExampleSealOptions_completes() {
	ctx := context.Background()
	engine, err := rap.New(rap.Options{})
	if err != nil {
		log.Fatal(err)
	}
	key, keyFile := newKey()
	defer os.Remove(keyFile)
	recipients := []string{key}

	first, err := engine.Seal(ctx, []rap.Binding{{
		ID: "crm-database", Policy: "./policies/crm-database.yaml", Dir: "examples", Partial: true,
		Parameters: map[string]any{"username": "crm-agent"},
	}}, rap.SealOptions{Recipients: recipients})
	if err != nil {
		log.Fatal(err)
	}
	files := []rap.ProfileFile{{Name: "first.profile.yaml", Data: first}}

	second, err := engine.Seal(ctx, []rap.Binding{{
		ID: "crm-database", Policy: "./policies/crm-database.yaml", Dir: "examples",
		Parameters: map[string]any{"password": rap.Secret("made-up-password")},
	}}, rap.SealOptions{Recipients: recipients, Completes: files})
	if err != nil {
		log.Fatal(err)
	}
	files = append(files, rap.ProfileFile{Name: "second.profile.yaml", Data: second})

	profile, err := rap.Unseal(ctx, files, rap.UnsealOptions{PrivateKeyFile: keyFile})
	if err != nil {
		log.Fatal(err)
	}
	received, err := rap.ResolveProfile(ctx, rap.ProfileFile{Name: "both.yaml", Data: profile}, rap.ReadSecrets)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(received[0].Parameters)
	// Output:
	// [database=crm host=db.example.com password=<secret> port=5432 sslmode=verify-full username=crm-agent]
}

// A secret is not printed by accident.
func ExampleSecret() {
	b := rap.Binding{ID: "crm", Policy: "core.http.bearer", Parameters: map[string]any{"token": rap.Secret("made-up-token")}}
	fmt.Printf("%v\n%#v\n", b.Parameters, b.Parameters["token"])
	// Output:
	// map[token:<secret>]
	// <secret>
}

// newKey makes the key pair of a recipient. It returns the public key and the
// name of a file with the private one.
func newKey() (public, privateFile string) {
	key, err := age.GenerateHybridIdentity()
	if err != nil {
		log.Fatal(err)
	}
	file, err := os.CreateTemp("", "example-*.key")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Fprintln(file, key)
	if err := file.Close(); err != nil {
		log.Fatal(err)
	}
	return key.Recipient().String(), file.Name()
}

// sealInCode is the example of library-overview.md.
func sealInCode(ctx context.Context, password, publicKey string) ([]byte, error) {
	engine, err := rap.New(rap.Options{})
	if err != nil {
		return nil, err
	}
	return engine.Seal(ctx, []rap.Binding{{
		ID:         "crm-database",
		Policy:     "./examples/policies/crm-database.yaml",
		Parameters: map[string]any{"username": "agent", "password": rap.Secret(password)},
	}}, rap.SealOptions{Recipients: []string{publicKey}})
}

// The shortest way from a secret in code to a profile.
func Example_overview() {
	key, err := age.GenerateHybridIdentity()
	if err != nil {
		log.Fatal(err)
	}
	profile, err := sealInCode(context.Background(), "made-up-password", key.Recipient().String())
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(bytes.Contains(profile, []byte("ENC[AES256_GCM")), bytes.Contains(profile, []byte("made-up-password")))
	// Output: true false
}

// Find a policy by its ID and see what it expects, for example to ask for the
// values in a form. A path or another reference instead of an ID goes to
// Describe.
func ExampleEngine_FindPolicy() {
	engine, err := rap.New(rap.Options{LookupPaths: []string{"examples/policies"}})
	if err != nil {
		log.Fatal(err)
	}
	policy, err := engine.FindPolicy(context.Background(), "crm.database")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(policy.Title, "in", policy.Reference)
	for _, v := range policy.Open {
		fmt.Println(v.Name, v.Type, "secret:", v.Secret, "required:", v.Required, "default:", v.Default)
	}
	// Output:
	// CRM database in ./examples/policies/crm-database.yaml
	// password string secret: true required: true default: <nil>
	// username string secret: false required: true default: <nil>
}

// Say in code where policies and secrets come from, without any settings file.
func ExampleOptions() {
	store := map[string]string{"vault://crm/password": "made-up-password"} // your own secret store
	engine, err := rap.New(rap.Options{
		NoConfig:    true,
		LookupPaths: []string{"examples/policies"},
		Sources: map[string]rap.Source{
			"acme": {Address: "github.com/acme/infra//access/policies"},
		},
		Resolvers: map[string]rap.Resolver{
			"vault": func(ctx context.Context, pointer string) (string, error) {
				value, ok := store[pointer]
				if !ok {
					return "", errors.New("the store has no such entry")
				}
				return value, nil
			},
		},
	})
	if err != nil {
		log.Fatal(err)
	}
	policy, err := engine.FindPolicy(context.Background(), "crm.database")
	if err != nil {
		log.Fatal(err)
	}
	bindings, err := engine.Resolve(context.Background(), []rap.Binding{{
		ID:         "crm",
		Policy:     policy.Reference,
		Parameters: map[string]any{"username": "agent", "password": "vault://crm/password"},
	}}, rap.ReadSecrets)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(bindings[0].Parameters)
	// Output:
	// [database=crm host=db.example.com password=<secret> port=5432 sslmode=verify-full username=agent]
}
