//go:build unix

package resolve_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/0xcfff/rap/internal/document"
	"github.com/0xcfff/rap/internal/resolve"
)

const (
	secret = "s3cret-value" // what the scripts print

	// patience limits waits that end early on success, so it can be long
	// enough for a loaded machine.
	patience = 15 * time.Second
	// tooLong is well above what any limit in these specs allows and below
	// the 20 seconds and more that the scripts would hang.
	tooLong = 10 * time.Second
	// survival is how long to look for a child that should be dead: hang.sh
	// needs 2 seconds to show that it is alive.
	survival = 2500 * time.Millisecond
)

// withCommand returns a registry whose scheme "x" runs the command.
func withCommand(command string, timeout time.Duration) *resolve.Registry {
	return resolve.New(map[string]document.ExternalResolver{"x": {Command: command, Timeout: timeout}}, nil, nil)
}

// withScript is withCommand for a script of testdata.
func withScript(script string, timeout time.Duration) *resolve.Registry {
	GinkgoHelper()
	path, err := filepath.Abs(filepath.Join("../../testdata/resolve", script))
	Expect(err).NotTo(HaveOccurred())
	return withCommand(path, timeout)
}

// withGate is withCommand for a script like count.sh that, instead of taking a
// fixed time, prints the value only once open was called.
func withGate() (r *resolve.Registry, open func()) {
	GinkgoHelper()
	dir := GinkgoT().TempDir()
	script, gate := filepath.Join(dir, "gate.sh"), filepath.Join(dir, "open")
	Expect(os.WriteFile(script, []byte(`#!/bin/sh
echo call >> "${1#*://}"
while [ ! -e "${0%/*}/open" ]; do sleep 0.05; done
echo "`+secret+`"
`), 0o700)).To(Succeed())
	return withCommand(script, time.Minute), func() {
		GinkgoHelper()
		write(gate, "")
	}
}

func calls(path string) int {
	GinkgoHelper()
	data, err := os.ReadFile(path)
	Expect(err).NotTo(HaveOccurred())
	return strings.Count(string(data), "\n")
}

type result struct {
	value string
	err   error
}

// readInBackground sends the result of Read once it is there.
func readInBackground(ctx context.Context, r *resolve.Registry, pointer string) <-chan result {
	results := make(chan result, 1)
	go func() {
		defer GinkgoRecover()
		value, err := r.Read(ctx, pointer, "b.yaml")
		results <- result{value, err}
	}()
	return results
}

var _ = Describe("External command", func() {
	DescribeTable("gets the pointer as its only argument, without a shell",
		func(pointer string) {
			marker := filepath.Join(GinkgoT().TempDir(), "marker")
			pointer = strings.ReplaceAll(pointer, "{marker}", marker)
			Expect(withScript("args.sh", 0).Read(context.Background(), pointer, "b.yaml")).To(Equal("1[" + pointer + "]"))
			Expect(marker).NotTo(BeAnExistingFile(), "a shell has run a part of the pointer")
		},
		EntryDescription("%q"),
		Entry(nil, "x://Group/Entry"),
		Entry(nil, "x://"),
		Entry(nil, "x://My Group/An  Entry "),
		Entry(nil, "x://a&b;c|d>e<f"),
		Entry(nil, "x://a; touch {marker}"),
		Entry(nil, "x://$(touch {marker})`touch {marker}`"),
		Entry(nil, `x://"double" 'single' \back $HOME * ?`),
		Entry(nil, "x://line\nbreak"),
	)

	It("is not split into words", func() {
		_, err := withCommand("echo hello", 0).Read(context.Background(), "x://a", "b.yaml")
		expectError(err, "", "x://a", "echo hello")
	})

	It("loses one line break of its output", func() {
		Expect(withScript("lines.sh", 0).Read(context.Background(), "x://a", "b.yaml")).To(Equal("one\ntwo\n"))
	})

	DescribeTable("gives an empty value if it prints nothing", func(body string) {
		script := filepath.Join(GinkgoT().TempDir(), "quiet.sh")
		Expect(os.WriteFile(script, []byte("#!/bin/sh\n"+body), 0o700)).To(Succeed())
		Expect(withCommand(script, 0).Read(context.Background(), "x://a", "b.yaml")).To(BeEmpty())
	},
		Entry("at all", ""),
		Entry("but a line break", "echo\n"),
	)

	It("reports a failure with the error output, but not the output", func() {
		_, err := withScript("fail.sh", 0).Read(context.Background(), "x://a", "b.yaml")
		expectError(err, secret, "x://a", "fail.sh", "exit status 3", "entry not found\nis the store open?")
	})

	It("is reported if it is missing", func() {
		_, err := withScript("no-such.sh", 0).Read(context.Background(), "x://a", "b.yaml")
		expectError(err, "", "x://a", "no-such.sh")
	})

	Context("when it hangs", func() {
		It("is ended after the timeout together with its children", func() {
			r := withScript("hang.sh", time.Second)
			var dir string
			// On a loaded machine the timeout can come before the child has
			// started. Such a run shows nothing about children: try again.
			Eventually(func(g Gomega) {
				dir = GinkgoT().TempDir()
				start := time.Now()
				_, err := r.Read(context.Background(), "x://"+dir, "b.yaml")
				took := time.Since(start)
				g.Expect(filepath.Join(dir, "started")).To(BeAnExistingFile(), "the child has not started")
				expectError(err, secret, "x://"+dir, "hang.sh", "1s", "waiting for the store")
				Expect(took).To(BeNumerically("<=", tooLong))
			}).WithTimeout(patience).Should(Succeed())
			Consistently(filepath.Join(dir, "survived")).WithTimeout(survival).WithPolling(50*time.Millisecond).
				ShouldNot(BeAnExistingFile(), "the child has survived")
		})

		It("is given up after the timeout even if a detached child holds the output open", func() {
			if _, err := exec.LookPath("setsid"); err != nil {
				Skip("no setsid")
			}
			start := time.Now()
			_, err := withScript("detach.sh", 300*time.Millisecond).Read(context.Background(), "x://a", "b.yaml")
			took := time.Since(start)
			expectError(err, "", "x://a", "300ms")
			Expect(took).To(BeNumerically("<=", tooLong))
		})

		It("is ended with its children when the caller is cancelled", func() {
			dir := GinkgoT().TempDir()
			ctx, cancel := context.WithCancel(context.Background())
			DeferCleanup(cancel)
			results := readInBackground(ctx, withScript("hang.sh", 20*time.Second), "x://"+dir)
			Eventually(filepath.Join(dir, "started")).WithTimeout(patience).Should(BeAnExistingFile())
			cancel()
			var got result
			Eventually(results).WithTimeout(patience).Should(Receive(&got))
			expectError(got.err, secret, "x://"+dir)
			Expect(got.err).To(MatchError(context.Canceled))
			Consistently(filepath.Join(dir, "survived")).WithTimeout(survival).WithPolling(50*time.Millisecond).
				ShouldNot(BeAnExistingFile(), "the child has survived")
		})
	})

	// The output may be incomplete then, so it is not used.
	It("fails if it leaves a child that holds the output open", func() {
		start := time.Now()
		_, err := withScript("leave.sh", 0).Read(context.Background(), "x://a", "b.yaml")
		took := time.Since(start)
		expectError(err, secret, "x://a", "leave.sh", "output open")
		Expect(took).To(BeNumerically("<=", tooLong))
	})

	Context("with several callers", func() {
		var log string

		BeforeEach(func() { log = filepath.Join(GinkgoT().TempDir(), "calls") })

		It("runs once", func() {
			r := withScript("count.sh", 0)
			var wg sync.WaitGroup
			for range 20 {
				wg.Go(func() {
					defer GinkgoRecover()
					Expect(r.Read(context.Background(), "x://"+log, "b.yaml")).To(Equal(secret))
				})
			}
			wg.Wait()
			Expect(r.Read(context.Background(), "x://"+log, "other/b.yaml")).To(Equal(secret))
			Expect(calls(log)).To(Equal(1))
		})

		It("runs once if it fails", func() {
			r := withScript("count-fail.sh", 0)
			for range 2 {
				_, err := r.Read(context.Background(), "x://"+log, "b.yaml")
				expectError(err, "", "exit status 1")
			}
			Expect(calls(log)).To(Equal(1))
		})

		It("gives the others the value when the first one is cancelled", func(spec SpecContext) {
			r, open := withGate()
			ctx, cancel := context.WithCancel(spec)
			DeferCleanup(cancel)

			first := readInBackground(ctx, r, "x://"+log)
			Eventually(log).WithTimeout(patience).Should(BeAnExistingFile())
			second := readInBackground(spec, r, "x://"+log)
			Consistently(second).WithTimeout(100 * time.Millisecond).ShouldNot(Receive())

			cancel()
			var got result
			Eventually(first).WithTimeout(patience).Should(Receive(&got))
			Expect(got.err).To(MatchError(context.Canceled))
			open()
			Eventually(second).WithTimeout(patience).Should(Receive(Equal(result{value: secret})))
		}, SpecTimeout(time.Minute))

		It("lets a waiting one give up while another one reads", func(spec SpecContext) {
			r, open := withGate()
			first := readInBackground(spec, r, "x://"+log)
			Eventually(log).WithTimeout(patience).Should(BeAnExistingFile())

			ctx, cancel := context.WithTimeout(spec, 20*time.Millisecond)
			DeferCleanup(cancel)
			_, err := r.Read(ctx, "x://"+log, "b.yaml")
			Expect(err).To(MatchError(context.DeadlineExceeded))

			open()
			Eventually(first).WithTimeout(patience).Should(Receive(Equal(result{value: secret})))
			Expect(calls(log)).To(Equal(1))
		}, SpecTimeout(time.Minute))
	})
})
