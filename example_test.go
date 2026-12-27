package rap_test

import (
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
	bindings, err := engine.Resolve(ctx, []string{"examples/database.yaml"}, rap.ReadSecrets)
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
	bindings, err := engine.Resolve(context.Background(), []string{"examples/database.yaml"}, rap.ReadSecrets)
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
	_, err = engine.Resolve(context.Background(), []string{"examples/database.yaml"}, rap.ReadSecrets)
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
func ExampleSealOptions_onReadableSecret() {
	engine, err := rap.New(rap.Options{LookupEnv: func(string) (string, bool) { return "crm-agent", true }})
	if err != nil {
		log.Fatal(err)
	}
	key, err := age.GenerateHybridIdentity()
	if err != nil {
		log.Fatal(err)
	}
	options := rap.SealOptions{
		Recipients: []string{key.Recipient().String()},
		OnReadableSecret: func(e *rap.ReadableSecretError) bool {
			fmt.Println(e)
			return e.Field == "bindings[0].parameters"
		},
	}
	_, err = engine.Seal(context.Background(), []string{"examples/database.yaml"}, options)
	fmt.Println("accepted:", err == nil)

	options.Metadata = map[string]string{"owner": "crm-agent"}
	_, err = engine.Seal(context.Background(), []string{"examples/database.yaml"}, options)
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
	sealed, err := engine.Seal(ctx, []string{"examples/database.yaml"}, rap.SealOptions{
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
