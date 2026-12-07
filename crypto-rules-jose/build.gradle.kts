plugins { id("buildsrc.convention.kotlin-library") }

description = "Nimbus JOSE+JWT and JJWT cryptographic API knowledge base"
dependencies { api(project(":crypto-rules-api")) }
