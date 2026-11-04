# Warning and language options: applied through a function so that no
# non-exported INTERFACE target ends up in the export set.
function(skihook_set_warnings target)
  if(MSVC)
    # cl.exe and clang-cl share this switch set.
    target_compile_options(${target} PRIVATE /W4 /WX /permissive- /Zc:__cplusplus)
  else()
    target_compile_options(${target} PRIVATE -Wall -Wextra -Werror -Wshadow)
    # No exceptions and no RTTI: every error is reported through a return code.
    target_compile_options(${target} PRIVATE
      $<$<COMPILE_LANGUAGE:CXX>:-fno-exceptions>
      $<$<COMPILE_LANGUAGE:CXX>:-fno-rtti>)
  endif()
endfunction()
