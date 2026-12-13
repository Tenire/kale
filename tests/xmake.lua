-- Test-only package requirements
add_requires("nlohmann_json")
add_requires("doctest")

target("test_kale")
    set_kind("binary")
    set_warnings("all", "extra")
    set_default(false)
    set_symbols("debug")
    set_strip("none")
    add_deps("kale_client", "kale_security", "kale_http", "kale_core")
    add_packages("doctest", "nlohmann_json")
    add_includedirs(".", "$(projectdir)/src")
    -- Independently compiled test sources: doctest sources include test_main.cpp; standalone probe lists only itself
    local function add_doctest(name, group, file)
        add_tests(name, {group = group, files = {file, "test_main.cpp"}})
    end

    add_doctest("core",                "http", "core/test_core.cpp")
    add_doctest("audit",               "http", "core/test_audit.cpp")
    add_doctest("layers",              "http", "core/test_layers.cpp")
    add_doctest("feature_errors",      "http", "core/test_feature_errors.cpp")
    add_doctest("http_status_helpers", "http", "core/test_http_status_helpers.cpp")
    add_doctest("response_hotpath",    "http", "core/test_response_hotpath.cpp")

    add_doctest("dispatch_fastpath",     "http", "routing/test_dispatch_fastpath.cpp")
    add_doctest("path_fastpath",         "http", "routing/test_path_fastpath.cpp")
    add_doctest("metadata_batch",        "http", "routing/test_metadata_batch.cpp")
    add_doctest("metadata_optimization", "http", "routing/test_metadata_optimization.cpp")
    add_doctest("route_enumeration",     "http", "routing/test_route_enumeration.cpp")
    add_doctest("typed_params",          "http", "routing/test_typed_params.cpp")

    add_doctest("conditional",         "http", "http/test_conditional.cpp")
    add_doctest("content_cache",       "unit", "http/test_content_cache.cpp")
    add_doctest("content_disposition", "http", "http/test_content_disposition.cpp")
    add_doctest("range",               "http", "http/test_range.cpp")
    add_doctest("representation",      "http", "http/test_representation.cpp")
    add_doctest("static_cache",        "http", "http/test_static_cache.cpp")
    add_doctest("form_stream",         "http", "http/test_form_stream.cpp")
    add_doctest("stream_optimization", "http", "http/test_stream_optimization.cpp")
    add_doctest("resumable_upload",    "http", "http/test_resumable_upload.cpp")

    add_doctest("binding_generic", "http", "binding/test_binding_generic.cpp")
    add_doctest("json",            "unit", "binding/test_json.cpp")
    add_doctest("validation",      "http", "binding/test_validation.cpp")
    add_doctest("openapi",         "http", "binding/test_openapi.cpp")

    add_doctest("crypto",         "unit", "security/test_crypto.cpp")
    add_doctest("csrf",           "http", "security/test_csrf.cpp")
    add_doctest("jwt",            "http", "security/test_jwt.cpp")
    add_doctest("evp_checksum",   "unit", "security/test_evp_checksum.cpp")
    add_doctest("crc32_checksum", "unit", "security/test_crc32_checksum.cpp")

    add_doctest("session",                "http", "middleware/test_session.cpp")
    add_doctest("application_middleware", "http", "middleware/test_application_middleware.cpp")
    add_doctest("governance",             "http", "middleware/test_governance.cpp")
    add_doctest("logger_routes",          "http", "middleware/test_logger_routes.cpp")
    add_doctest("middleware_errors",      "http", "middleware/test_middleware_errors.cpp")

    add_doctest("client_proxy", "http", "client/test_client_proxy.cpp")

    add_tests("request_body_probe", {group = "probe", files = "probes/request_body_probe.cpp"})

    -- Audit compile fixtures & runtime probe
    add_tests("audit_handler_without_dump",           {group = "compile", files = "audit_compile/handler_without_dump.cpp",           build_should_fail = true})
    add_tests("audit_handler_task_without_dump",      {group = "compile", files = "audit_compile/handler_task_without_dump.cpp",      build_should_fail = true})
    add_tests("audit_blueprint_conversion_lifetime",  {group = "compile", files = "audit_compile/blueprint_conversion_lifetime.cpp",  build_should_pass = true})
    add_tests("audit_mutable_sync_handler",           {group = "compile", files = "audit_compile/mutable_sync_handler.cpp",           build_should_pass = true})
    add_tests("audit_json_scalar_descendant_lifetime",{group = "probe",   files = "audit_compile/json_scalar_descendant_lifetime.cpp"})
