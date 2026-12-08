using Xunit;

namespace NetControl.Tests
{
    /// <summary>
    /// Sparkline mapping. A zero peak or an overshooting sample used to be a divide-by-zero /
    /// off-canvas line, so the clamp is worth pinning down.
    /// </summary>
    public class SparklineTests
    {
        [Theory]
        [InlineData(0, 100, 60)]      // idle sits on the baseline
        [InlineData(50, 100, 30)]     // half of the peak sits halfway
        [InlineData(100, 100, 0)]     // peak sits on the top edge
        [InlineData(250, 100, 0)]     // overshoot is clamped, never above the canvas
        [InlineData(5, 0, 60)]        // no samples of interest: no divide by zero
        public void SparkY_ShouldMapValueOntoTheCanvas(double value, double peak, double expected)
        {
            Assert.Equal(expected, MainWindow.SparkY(value, peak, 60));
        }
    }
}
