NetHawk 1.2.3.1

FINAL RELEASE

NetHawk 1.2.3.1 is the final version of the NetHawk project. No further
versions are planned.

OVERVIEW

NetHawk is a Windows network toolkit that brings together network
information, diagnostics, connection monitoring, and performance
reporting.

FEATURES

-   Live network connection monitoring.
-   Network information and statistics.
-   Network diagnostics, including ping, DNS, TCP connectivity tests,
    and traceroute.
-   Threaded port scanning.
-   Network performance monitoring.
-   Upload and download throughput measurements based on network traffic
    observed by the computer.
-   CSV and text-log reporting for supported results.

NETWORK THROUGHPUT NOTE

The upload and download measurements report the traffic observed by the
computer during the measurement interval. They are estimates of current
network throughput, not a test of the internet connection’s maximum
available speed. Results can be low when little data is being
transferred during the measurement.

REQUIREMENTS

-   Microsoft Windows.
-   Python 3.
-   The psutil Python package.

Install psutil if it is not already installed:

    python -m pip install psutil

FILES

Keep the following files together in the same folder:

-   Nethawk 1.2.3.1.py The NetHawk application.

-   NetHawk 1.2.3.1.bat The Windows batch launcher.

-   ReadMe.txt This documentation.

RUNNING NETHAWK

1.  Make sure Python 3 and psutil are installed.
2.  Keep the Python script and batch launcher in the same folder.
3.  Double-click “NetHawk 1.2.3.1.bat” to launch the application.

You can also run the application from Command Prompt:

    python "Nethawk 1.2.3.1.py"

LOGS AND CSV OUTPUT

NetHawk may create text-log and CSV files to record supported diagnostic
and performance results. Keep these files if you want to retain your
historical records. Review them before sharing, since network
diagnostics can contain hostnames, IP addresses, timestamps, and other
environment details.

FINAL VERSION STATEMENT

NetHawk 1.2.3.1 is the final release of NetHawk.

This README describes the final 1.2.3.1 release.
