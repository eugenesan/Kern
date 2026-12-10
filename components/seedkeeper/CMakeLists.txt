# ESP-IDF component metadata.  The Nexus 5 port links this source directly
# through ports/nexus5/CMakeLists.txt; upstream builds it as a component.
idf_component_register(SRCS "seedkeeper.c"
                       INCLUDE_DIRS "."
                       PRIV_REQUIRES mbedtls libwally-core)

# Applet v0.1 secure channel: needed by cards that report
# needs_secure_channel.  Plaintext-only builds can turn it off.
target_compile_definitions(${COMPONENT_LIB} PRIVATE SEEDKEEPER_SECURE_CHANNEL=1)
