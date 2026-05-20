Feature: Epitaph boot smoke tests

  Scenario: x86_64 normal boot reaches the kernel marker
    When I run "just test-boot-x86_64"
    Then the command output contains "Epitaph kernel entered"

  Scenario: aarch64 normal boot reaches the loader marker
    When I run "just test-boot-aarch64"
    Then the command output contains "Epitaph loader hello from UEFI"

  Scenario: x86_64 exception test reaches the breakpoint marker
    When I run "just test-exception-x86_64"
    Then the command output contains "Epitaph exception kind=breakpoint"

  Scenario: x86_64 zombie test completes the serial handshake
    When I run "just test-zombie-x86_64"
    Then the command output contains "OK pong"
