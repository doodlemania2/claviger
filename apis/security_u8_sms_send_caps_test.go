package apis_test

import (
	"fmt"
	"net/http"
	"testing"
	"time"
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

	// the hour's budget is spent: no text, and the same answer a number with
	// no account gets (a 429 would tell them apart)
	if status := env.requestFrom("198.51.100.99", u8Number(4)); status != http.StatusOK {
		t.Fatalf("5th send of the hour: %d, want the usual 200", status)
	}
	env.waitText(4)
	time.Sleep(100 * time.Millisecond)
	if n := len(env.fake.messages()); n != 4 {
		t.Fatalf("%d texts, want 4", n)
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

// The collection budget pays for texts that are queued, not for requests: a
// request refused by the per-number limit, or for a number that gets no text,
// does not use it up.
func TestSMSOTPCollectionBudgetCountsQueuedTextsOnly(t *testing.T) {
	t.Parallel()

	env := newSMSEnv(t, false) // sign-up off: an unknown number gets no text
	env.setSendCaps(-1, 4)

	known, other := u8Number(1), u8Number(2)
	env.addBidder(known)
	env.addBidder(other)

	// many addresses asking for numbers that get no text
	for i := 0; i < 8; i++ {
		if status := env.requestFrom(fmt.Sprintf("198.51.100.%d", 20+i), u8Number(100+i)); status != http.StatusOK {
			t.Fatalf("unknown number %d: %d", i, status)
		}
	}

	// three texts to one number, then the per-number limit refuses
	for i := 0; i < 3; i++ {
		if status := env.requestFrom("198.51.100.40", known); status != http.StatusOK {
			t.Fatalf("known number, request %d: %d", i, status)
		}
	}
	for i := 0; i < 3; i++ {
		if status := env.requestFrom("198.51.100.41", known); status != http.StatusTooManyRequests {
			t.Fatalf("per-number limit, request %d: %d, want 429", i, status)
		}
	}

	// the fourth text of the hour is still there to send...
	if status := env.requestFrom("198.51.100.42", other); status != http.StatusOK {
		t.Fatalf("a refused request used up the collection budget: %d", status)
	}

	// ...and the fifth is not: no text, and the same 200 an unknown number
	// gets, so the answer does not say which numbers have an account
	if status := env.requestFrom("198.51.100.43", other); status != http.StatusOK {
		t.Fatalf("5th text of the hour, known number: %d, want 200", status)
	}
	if status := env.requestFrom("198.51.100.44", u8Number(300)); status != http.StatusOK {
		t.Fatalf("5th text of the hour, unknown number: %d, want 200", status)
	}

	env.waitText(4)
}
