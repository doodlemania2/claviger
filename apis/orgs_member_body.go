package apis

type orgMemberBody struct {
	User   string    `json:"user" form:"user"`
	Role   *string   `json:"role" form:"role"`
	Status *string   `json:"status" form:"status"`
	Tags   *[]string `json:"tags" form:"tags"`
	// ConfirmLapsedDomain reactivates a member whom a lapsed single sign-on
	// domain suspended (a 409 explains the risk without it).
	ConfirmLapsedDomain bool `json:"confirmLapsedDomain" form:"confirmLapsedDomain"`
}
