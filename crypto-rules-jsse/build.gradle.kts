plugins { id("buildsrc.convention.kotlin-library") }

description = "JSSE TLS configuration and operation knowledge base"
dependencies { api(project(":crypto-rules-api")) }
