package main

import (
	"log"

	"kael/internal/config"
	"kael/internal/database"
	"kael/internal/email"
	"kael/internal/workers"
)

func main() {
	cfg, err := config.Load()
	if err != nil {
		log.Fatal("Unable to load config:", err)
	}

	pool, err := database.Connect(cfg)
	if err != nil {
		log.Fatal("Unable to connect to db:", err)
	}
	defer pool.Close()

	mailer := email.NewClient(cfg)

	log.Println("Worker starting")
	if err := workers.Run(cfg, mailer, pool); err != nil {
		log.Fatal("Worker failed:", err)
	}
}
