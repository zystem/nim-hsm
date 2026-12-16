## Fuzz target for the configuration (src/nimhsm/yamltree.nim and config.nim `parseConfig`): the same entry point as
## `nimhsm check`. The only allowed way to refuse a file is a ConfigError; any other exception is a fault.
import ./harness
import ../src/nimhsm/config

fuzzEntry(input):
  try:
    discard parseConfig(input)
  except ConfigError:
    discard
