package core

// Default send budgets of a text-message sign-in collection (TDP-1047 U8). A
// venue full of bidders shares one wifi address, so the per-address default is
// generous; it still stops a script from cycling through numbers.
const (
	DefaultSMSOTPSendsPerIPHour = 200
	DefaultSMSOTPSendsPerHour   = 1000
)

// SendsPerIPHour returns the codes one client address may have sent per hour,
// or 0 when that cap is off.
func (c SMSOTPConfig) SendsPerIPHour() int {
	return sendBudget(c.MaxSendsPerIPHour, DefaultSMSOTPSendsPerIPHour)
}

// SendsPerHour returns the codes the collection may send per hour in total, or
// 0 when that cap is off.
func (c SMSOTPConfig) SendsPerHour() int {
	return sendBudget(c.MaxSendsPerHour, DefaultSMSOTPSendsPerHour)
}

func sendBudget(configured, def int) int {
	switch {
	case configured < 0:
		return 0
	case configured == 0:
		return def
	}

	return configured
}
