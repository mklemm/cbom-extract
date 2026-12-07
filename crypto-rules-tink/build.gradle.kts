plugins { id("buildsrc.convention.kotlin-library") }

description = "Tink cryptographic API knowledge base"
dependencies { api(project(":crypto-rules-api")) }
