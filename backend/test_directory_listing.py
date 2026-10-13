from http.server import BaseHTTPRequestHandler, HTTPServer


class DirectoryListingHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = """
        <!DOCTYPE html>
        <html>
        <head>
            <title>Index of /</title>
        </head>
        <body>
            <h1>Index of /</h1>
            <ul>
                <li><a href="documents/">documents/</a></li>
                <li><a href="uploads/">uploads/</a></li>
                <li><a href="backup.zip">backup.zip</a></li>
            </ul>
        </body>
        </html>
        """

        body_bytes = body.encode("utf-8")

        self.send_response(200)
        self.send_header(
            "Content-Type",
            "text/html; charset=utf-8"
        )
        self.send_header(
            "Content-Length",
            str(len(body_bytes))
        )
        self.end_headers()

        self.wfile.write(body_bytes)

    def log_message(self, format, *args):
        pass


server = HTTPServer(
    ("127.0.0.1", 8765),
    DirectoryListingHandler
)

print(
    "Test directory-listing server running at "
    "http://127.0.0.1:8765"
)

try:
    server.serve_forever()
except KeyboardInterrupt:
    print("\nTest server stopped.")
finally:
    server.server_close()