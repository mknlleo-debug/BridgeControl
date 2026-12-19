package com.bridgecontrol.app;

import android.graphics.Bitmap;
import android.graphics.Canvas;
import android.graphics.Paint;
import android.graphics.Rect;
import android.media.MediaCodec;
import android.media.MediaCodecInfo;
import android.media.MediaFormat;
import android.media.MediaMuxer;

import java.io.File;
import java.nio.ByteBuffer;

/**
 * Records the shared-screen frames the phone already receives into an MP4
 * (H.264 via MediaCodec + MediaMuxer). Frames arrive as Bitmaps; each is
 * drawn onto the encoder input surface at most ~10 fps.
 */
public class ScreenRec {
    private MediaCodec codec;
    private MediaMuxer muxer;
    private android.view.Surface surface;
    private int track = -1;
    private boolean muxerStarted = false;
    private volatile boolean running = false;
    private long startNs = 0;
    private long lastFrameMs = 0;
    public File file;

    public synchronized boolean start(File out, int width, int height) {
        stop();
        try {
            if (out.getParentFile() != null) out.getParentFile().mkdirs();
            int w = Math.max(16, width & ~1);
            int h = Math.max(16, height & ~1);
            MediaFormat fmt = MediaFormat.createVideoFormat(
                    MediaFormat.MIMETYPE_VIDEO_AVC, w, h);
            fmt.setInteger(MediaFormat.KEY_COLOR_FORMAT,
                    MediaCodecInfo.CodecCapabilities.COLOR_FormatSurface);
            fmt.setInteger(MediaFormat.KEY_BIT_RATE, Math.max(500_000, w * h));
            fmt.setInteger(MediaFormat.KEY_FRAME_RATE, 10);
            fmt.setInteger(MediaFormat.KEY_I_FRAME_INTERVAL, 2);
            codec = MediaCodec.createEncoderByType(MediaFormat.MIMETYPE_VIDEO_AVC);
            codec.configure(fmt, null, null, MediaCodec.CONFIGURE_FLAG_ENCODE);
            surface = codec.createInputSurface();
            codec.start();
            muxer = new MediaMuxer(out.getAbsolutePath(),
                    MediaMuxer.OutputFormat.MUXER_OUTPUT_MPEG_4);
            file = out;
            track = -1;
            muxerStarted = false;
            startNs = System.nanoTime();
            lastFrameMs = 0;
            running = true;
            drain(false);
            return true;
        } catch (Exception e) {
            stop();
            return false;
        }
    }

    public boolean isRunning() { return running; }

    /** Feed one received screen frame. Throttled to ~10 fps. */
    public synchronized void frame(Bitmap bmp) {
        if (!running || bmp == null || surface == null) return;
        long now = System.currentTimeMillis();
        if (now - lastFrameMs < 100) return;
        lastFrameMs = now;
        try {
            Canvas c = surface.lockCanvas(null);
            try {
                c.drawColor(android.graphics.Color.BLACK);
                Rect dst = new Rect(0, 0, c.getWidth(), c.getHeight());
                c.drawBitmap(bmp, null, dst, new Paint(Paint.FILTER_BITMAP_FLAG));
            } finally {
                surface.unlockCanvasAndPost(c);
            }
            drain(false);
        } catch (Exception ignored) { }
    }

    private void drain(boolean end) {
        if (codec == null) return;
        try {
            if (end) codec.signalEndOfInputStream();
            MediaCodec.BufferInfo info = new MediaCodec.BufferInfo();
            long deadline = System.currentTimeMillis() + 2000;
            while (true) {
                int idx = codec.dequeueOutputBuffer(info, end ? 10000 : 0);
                if (idx == MediaCodec.INFO_TRY_AGAIN_LATER) {
                    if (!end) break;
                    if (System.currentTimeMillis() > deadline) break;
                    continue;
                } else if (idx == MediaCodec.INFO_OUTPUT_FORMAT_CHANGED) {
                    if (!muxerStarted) {
                        track = muxer.addTrack(codec.getOutputFormat());
                        muxer.start();
                        muxerStarted = true;
                    }
                } else if (idx >= 0) {
                    ByteBuffer buf = codec.getOutputBuffer(idx);
                    if (buf != null && info.size > 0 && muxerStarted
                            && (info.flags & MediaCodec.BUFFER_FLAG_CODEC_CONFIG) == 0) {
                        buf.position(info.offset);
                        buf.limit(info.offset + info.size);
                        if (info.presentationTimeUs == 0) {
                            info.presentationTimeUs =
                                    (System.nanoTime() - startNs) / 1000;
                        }
                        muxer.writeSampleData(track, buf, info);
                    }
                    codec.releaseOutputBuffer(idx, false);
                    if ((info.flags & MediaCodec.BUFFER_FLAG_END_OF_STREAM) != 0) break;
                }
            }
        } catch (Exception ignored) { }
    }

    public synchronized File stop() {
        File out = file;
        boolean hadFrames = muxerStarted;
        if (running) {
            running = false;
            drain(true);
            hadFrames = muxerStarted;
        }
        try { if (codec != null) { codec.stop(); } } catch (Exception ignored) { }
        try { if (codec != null) codec.release(); } catch (Exception ignored) { }
        try { if (surface != null) surface.release(); } catch (Exception ignored) { }
        try { if (muxer != null && muxerStarted) muxer.stop(); } catch (Exception ignored) { }
        try { if (muxer != null) muxer.release(); } catch (Exception ignored) { }
        codec = null; surface = null; muxer = null; muxerStarted = false; track = -1;
        file = null;
        if (out != null && (!hadFrames || !out.exists() || out.length() == 0)) {
            try { out.delete(); } catch (Exception ignored) { }
            return null;
        }
        return out;
    }
}
