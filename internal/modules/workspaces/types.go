package workspaces

type Summary struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Slug string `json:"slug"`
	Role string `json:"role" enum:"owner,admin,member,viewer"`
}

type ListResponse struct {
	Workspaces []Summary `json:"workspaces"`
}
