# route_packet_tracer

A route packet tracer program that prints the route packets trace to the network host. This is similar to the traceroute program on Unix-like systems.

Install dependencies
```
poetry install
```

Run the program
```
poetry run python main.py google.com <host>
```

For example, run the program with google.com as the input
```
poetry run python main.py google.com
```

Check for dependency issues
```
poetry run deptry .
```