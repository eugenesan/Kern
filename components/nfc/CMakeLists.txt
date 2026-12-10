# ESP-IDF component metadata.  The host simulator links these sources
# directly through simulator/CMakeLists.txt.
if(CONFIG_KERN_NFC_BACKEND_PN532)
  set(nfc_srcs "nfc.c" "nfc_pn532.c")
  set(nfc_reqs driver esp_driver_i2c esp_driver_gpio)
else()
  set(nfc_srcs "nfc.c")
  set(nfc_reqs "")
endif()

idf_component_register(SRCS ${nfc_srcs}
                       INCLUDE_DIRS "."
                       PRIV_REQUIRES ${nfc_reqs})

if(CONFIG_KERN_NFC_BACKEND_PN532)
  target_compile_definitions(${COMPONENT_LIB} PRIVATE KERN_NFC_BACKEND_PN532=1)
endif()
