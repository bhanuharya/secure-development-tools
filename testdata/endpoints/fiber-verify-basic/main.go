package main

import "github.com/gofiber/fiber/v2"

func main() {
	app := fiber.New()
	group := app.Group("/api/auth")
	group.Use(VerifyBasic)
	group.Post("/token", issueToken)
	group.Post("/revoke", revokeToken)
}
