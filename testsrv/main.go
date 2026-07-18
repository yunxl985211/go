package main

import (
	"fmt"
	"log"
	"net/http"
)

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx/1.25.3")
		w.Header().Set("X-Powered-By", "PHP/8.2.0")
		w.WriteHeader(200)
		fmt.Fprintln(w, "<html><head><meta name=\"generator\" content=\"WordPress 6.4.1\"></head><body>hello</body></html>")
	})
	mux.HandleFunc("/robots.txt", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx/1.25.3")
		fmt.Fprintln(w, "User-agent: *")
		fmt.Fprintln(w, "Disallow: /admin")
	})
	log.Println("test server on :18099")
	log.Fatal(http.ListenAndServe("127.0.0.1:18099", mux))
}
