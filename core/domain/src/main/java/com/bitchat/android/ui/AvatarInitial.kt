package com.bitchat.android.ui

import com.bitchat.core.uiAvatarInitial

/** The first character as people see it, so that a leading emoji stays whole. Delegated to `bitchat-core`. */
fun avatarInitial(name: String): String = uiAvatarInitial(name)
