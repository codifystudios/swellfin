package rpc

import (
	"context"
	"errors"
	"log/slog"
	"net/http"

	"github.com/codify-studios/swellfin/internal/modules/auth"
)

type sessionTokenKey struct{}

func (r *Router) Authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(
		w http.ResponseWriter,
		req *http.Request,
	) {
		cookie, err := req.Cookie(r.sessions.Cookie.Name)
		if err != nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}

		_, err = r.validateSession(req.Context(), cookie.Value)

		if errors.Is(err, auth.ErrInvalidCredentials) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}

		if err != nil {
			slog.Error(
				"websocket authentication failed",
				"error",
				err,
			)

			http.Error(
				w,
				"internal server error",
				http.StatusInternalServerError,
			)

			return
		}

		ctx := context.WithValue(
			req.Context(),
			sessionTokenKey{},
			cookie.Value,
		)

		next.ServeHTTP(w, req.WithContext(ctx))
	})
}

func (r *Router) validateSession(
	ctx context.Context,
	token string,
) (string, error) {
	userID, err := r.authService.SessionUser(ctx, r.sessions, token)
	if err != nil {
		return "", err
	}

	return userID.String(), nil
}

func sessionToken(ctx context.Context) string {
	token, _ := ctx.Value(sessionTokenKey{}).(string)

	return token
}
