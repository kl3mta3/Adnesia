plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

val adnesiaVersion: String = rootProject.file("../VERSION").readText().trim()

android {
    namespace = "com.adnesia.android"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.adnesia.android"
        minSdk = 29
        targetSdk = 35
        versionCode = adnesiaVersion.split("-")[0].split(".").let { p ->
            (p.getOrNull(0)?.toIntOrNull() ?: 0) * 10000 + (p.getOrNull(1)?.toIntOrNull() ?: 0) * 100 + (p.getOrNull(2)?.toIntOrNull() ?: 0)
        }
        versionName = adnesiaVersion
    }

    val keystorePath = System.getenv("ADNESIA_KEYSTORE_FILE")
    signingConfigs {
        if (keystorePath != null) {
            create("release") {
                storeFile = file(keystorePath)
                storePassword = System.getenv("ADNESIA_KEYSTORE_PASSWORD")
                keyAlias = System.getenv("ADNESIA_KEY_ALIAS")
                keyPassword = System.getenv("ADNESIA_KEY_PASSWORD")
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            signingConfig = if (keystorePath != null) signingConfigs.getByName("release") else signingConfigs.getByName("debug")
        }
    }

    buildFeatures {
        buildConfig = true
    }

    packaging {
        jniLibs {
            useLegacyPackaging = true
            keepDebugSymbols += "**/libadnesia.so"
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions { jvmTarget = "17" }

    lint {
        checkReleaseBuilds = false
        abortOnError = false
    }
}

dependencies {
    implementation("androidx.core:core-ktx:1.15.0")
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("androidx.activity:activity-ktx:1.9.3")
    implementation("androidx.webkit:webkit:1.12.1")
    implementation("androidx.lifecycle:lifecycle-livedata-ktx:2.8.7")
}
