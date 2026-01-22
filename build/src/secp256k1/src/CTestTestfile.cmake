# CMake generated Testfile for 
# Source directory: /app/src/secp256k1/src
# Build directory: /app/build/src/secp256k1/src
# 
# This file includes the relevant testing commands required for 
# testing this directory and lists subdirectories to be tested as well.
add_test(noverify_tests "/app/build/src/secp256k1/src/noverify_tests")
set_tests_properties(noverify_tests PROPERTIES  _BACKTRACE_TRIPLES "/app/src/secp256k1/src/CMakeLists.txt;90;add_test;/app/src/secp256k1/src/CMakeLists.txt;0;")
add_test(tests "/app/build/src/secp256k1/src/tests")
set_tests_properties(tests PROPERTIES  _BACKTRACE_TRIPLES "/app/src/secp256k1/src/CMakeLists.txt;95;add_test;/app/src/secp256k1/src/CMakeLists.txt;0;")
add_test(exhaustive_tests "/app/build/src/secp256k1/src/exhaustive_tests")
set_tests_properties(exhaustive_tests PROPERTIES  _BACKTRACE_TRIPLES "/app/src/secp256k1/src/CMakeLists.txt;104;add_test;/app/src/secp256k1/src/CMakeLists.txt;0;")
