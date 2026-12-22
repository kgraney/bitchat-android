package com.bitchat.android.services.meshgraph

import android.util.Log

/**
 * Computes shortest paths on the current mesh graph via shared Rust `bitchat-core`
 * (`MeshTopologyGraph` deterministic BFS over confirmed bidirectional edges).
 */
object RoutePlanner {
    private const val TAG = "RoutePlanner"

    /**
     * Return full path [src, ..., dst] if reachable, else null.
     */
    fun shortestPath(src: String, dst: String): List<String>? {
        val path = MeshGraphService.getInstance().shortestPath(src, dst)
        if (path != null) {
            Log.d(TAG, "Computed path $path")
        }
        return path
    }
}
