spec2def(d3d8.dll d3d8.spec)
add_library(d3d8_wrapper SHARED
    runtime.cpp
    device.cpp
    ${CMAKE_CURRENT_BINARY_DIR}/d3d8.def)
set_target_properties(d3d8_wrapper PROPERTIES OUTPUT_NAME "d3d8")
set_module_type(d3d8_wrapper win32dll)
target_link_libraries(d3d8_wrapper uuid)
add_importlibs(d3d8_wrapper kernel32 user32 gdi32 msvcrt ntdll)
set_subsystem(d3d8_wrapper windows)
