package apis_test

import (
	"fmt"
	"net/http"
	"testing"
)

func (env *smsEnv) requestFrom(ip, phone string) int {
	env.t.Helper()
	status, _ := env.doFrom(ip, http.MethodPost, "/api/collections/bidders/request-sms-otp", map[string]any{"phone": phone}, "")
	return status
}

// number n of a block of distinct valid US numbers
func u8Number(n int) string { return fmt.Sprintf("+1212555%04d", n) }

func (env *smsEnv) setSendCaps(perIP, perHour int) {
	env.t.Helper()
	env.col.SMSOTP.MaxSendsPerIPHour = perIP
	env.col.SMSOTP.MaxSendsPerHour = perHour
	if err := env.app.Save(env.col); err != nil {
		env.t.Fatal(err)
	}
}

// TDP-1047 U8: one client cycling through valid numbers (sign-up on) must not
// make the server send unbounded paid texts.
func TestSMSOTPSendsAreCappedPerClientAddress(t *testing.T) {
	t.Parallel()

	env := newSMSEnv(t, true)
	env.setSendCaps(5, -1)

	for i := 0; i < 5; i++ {
		if status := env.requestFrom("198.51.100.7", u8Number(i)); status != http.StatusOK {
			t.Fatalf("send %d: %d", i, status)
		}
	}

	if status := env.requestFrom("198.51.100.7", u8Number(5)); status != http.StatusTooManyRequests {
		t.Fatalf("6th number from one address: %d, want 429", status)
	}

	// another address is not affected
	if status := env.requestFrom("198.51.100.8", u8Number(6)); status != http.StatusOK {
		t.Fatalf("another address: %d", status)
	}

	env.waitText(6)
	if n := len(env.fake.messages()); n != 6 {
		t.Fatalf("%d texts sent, want 6", n)
	}
}

func TestSMSOTPSendsAreCappedPerCollectionPerHour(t *testing.T) {
	t.Parallel()

	env := newSMSEnv(t, true)
	env.setSendCaps(-1, 4)

	for i := 0; i < 4; i++ {
		if status := env.requestFrom(fmt.Sprintf("198.51.100.%d", 10+i), u8Number(i)); status != http.StatusOK {
			t.Fatalf("send %d: %d", i, status)
		}
	}

	if status := env.requestFrom("198.51.100.99", u8Number(4)); status != http.StatusTooManyRequests {
		t.Fatalf("5th send of the hour: %d, want 429", status)
	}
}

// The defaults leave a venue full of bidders on one wifi address alone, and
// still stop a script.
func TestSMSOTPSendCapDefaults(t *testing.T) {
	t.Parallel()

	env := newSMSEnv(t, true)

	for i := 0; i < 200; i++ {
		if status := env.requestFrom("198.51.100.7", u8Number(i)); status != http.StatusOK {
			t.Fatalf("send %d of the default hour budget: %d", i, status)
		}
	}

	if status := env.requestFrom("198.51.100.7", u8Number(200)); status != http.StatusTooManyRequests {
		t.Fatalf("61st send from one address: %d, want 429", status)
	}
}
